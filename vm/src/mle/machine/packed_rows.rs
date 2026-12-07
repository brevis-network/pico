//! A chunk's Global event table as the host keeps it from the chunk's proof to the group proof that
//! re-opens it ([`super::global_logup::ChunkTable`]).
//!
//! A block keeps every chunk's table until its last chunk is proved, since the group proofs'
//! challenges come from all of their commitments. On a block that cuts many chunks, a block of
//! point evaluations for one, that is about a thousand tables and tens of GiB of host memory.
//! Outside the zkVM the rows are kept compressed instead: each column's canonical values, through
//! zstd, one frame per column. The columns are mostly chunk numbers, clocks, address limbs and
//! kinds that repeat or climb slowly, and the tables of a point-evaluation block shrink about
//! fourfold. A table is packed on the [`PACKER`] thread, so the chunk's proof does not wait for
//! it, and unpacked a column per task.
//!
//! An error here cannot pass a group proof over other rows: the group prover commits the unpacked
//! rows again and holds them to the commitment the chunk's proof opened.

use p3_matrix::{dense::RowMajorMatrix, Matrix};
use pico_mle_core::global_logup::TABLE_WIDTH;

use super::riscv::Kb;

/// A table's rows, without the padding up to the fixed height.
pub(crate) struct PackedRows {
    height: usize,
    /// One zstd frame per column, in column order: the column's canonical values, little-endian.
    /// Set from `packing` the first time they are read, or at once if no thread packs them.
    #[cfg(not(target_os = "zkvm"))]
    columns: std::sync::OnceLock<Vec<Vec<u8>>>,
    /// Where the [`PACKER`] thread sends the frames, until `columns` takes them.
    #[cfg(not(target_os = "zkvm"))]
    packing: std::sync::Mutex<Option<std::sync::mpsc::Receiver<std::thread::Result<Frames>>>>,
    /// A guest build has no zstd, which is C; it keeps the rows as they are.
    #[cfg(target_os = "zkvm")]
    rows: RowMajorMatrix<Kb>,
}

/// zstd's level. On the tables of a point-evaluation block, level 1 packs them about 4.2 to 1 and
/// level 3 about 5.4 to 1, at about 1.7 and 1.0 GB/s on one core. The tables are packed while the
/// block is emulated, and on four GPUs, where emulation bounds that block, level 3 made it prove
/// 1 to 2% slower over six runs and level 1 did not.
#[cfg(not(target_os = "zkvm"))]
const LEVEL: i32 = 1;

/// A table's frames, one per column.
#[cfg(not(target_os = "zkvm"))]
type Frames = Vec<Vec<u8>>;

/// The thread that packs the tables, one for the process. On a point-evaluation block on four
/// GPUs, about nine tables a second come to it, of tens of MB each, at about 1.7 GB/s: it is
/// busy about a fifth of the time.
#[cfg(not(target_os = "zkvm"))]
static PACKER: super::background::Workers = super::background::Workers::new("pack-global-table");

#[cfg(not(target_os = "zkvm"))]
impl PackedRows {
    /// Queues `rows` for the [`PACKER`] thread.
    pub(crate) fn pack(rows: RowMajorMatrix<Kb>) -> Self {
        assert_eq!(
            rows.width(),
            TABLE_WIDTH,
            "a Global table is {TABLE_WIDTH} wide"
        );
        let rows = std::sync::Arc::new(rows);
        let (frames, packing) = std::sync::mpsc::sync_channel(1);
        let job = {
            let rows = std::sync::Arc::clone(&rows);
            Box::new(move || {
                let packed =
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| pack_columns(&rows)));
                // The table may be gone, its run stopped: nobody then reads the frames.
                let _ = frames.send(packed);
            })
        };
        // A job that does not run is dropped, and the caller keeps the rows to fall back on.
        let packing = PACKER.run(1, job).is_ok().then_some(packing);
        Self::packing_on(rows, packing)
    }

    /// The rows, packed by the thread that sends them to `packing`, or on the calling thread if
    /// there is none.
    fn packing_on(
        rows: std::sync::Arc<RowMajorMatrix<Kb>>,
        packing: Option<std::sync::mpsc::Receiver<std::thread::Result<Frames>>>,
    ) -> Self {
        let height = rows.height();
        match packing {
            Some(packing) => Self {
                height,
                columns: std::sync::OnceLock::new(),
                packing: std::sync::Mutex::new(Some(packing)),
            },
            // Out of threads, say: the chunk's proof waits for the packing instead of failing.
            None => Self {
                height,
                columns: pack_columns(&rows).into(),
                packing: std::sync::Mutex::new(None),
            },
        }
    }

    /// The frames, waiting for the [`PACKER`] thread the first time.
    fn columns(&self) -> &[Vec<u8>] {
        self.columns.get_or_init(|| {
            let packing = self
                .packing
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
                .expect("the frames are taken from the packer once");
            packing
                .recv()
                .expect("the packer sends every table it takes its frames")
                .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
        })
    }

    /// The rows, unpacked a column per task.
    pub(crate) fn unpack(&self) -> RowMajorMatrix<Kb> {
        use p3_field::PrimeCharacteristicRing;
        use p3_maybe_rayon::prelude::*;

        let columns: Vec<Vec<u8>> = self
            .columns()
            .par_iter()
            .map(|frame| self.unpack_column(frame))
            .collect();
        let mut values = vec![Kb::ZERO; self.height * TABLE_WIDTH];
        values
            .par_chunks_mut(TABLE_WIDTH)
            .enumerate()
            .for_each(|(row, cells)| fill_row(&columns, row, cells));
        RowMajorMatrix::new(values, TABLE_WIDTH)
    }

    /// [`Self::unpack`] on the calling thread alone, without rayon.
    pub(crate) fn unpack_on_this_thread(&self) -> RowMajorMatrix<Kb> {
        use p3_field::PrimeCharacteristicRing;

        let columns: Vec<Vec<u8>> = self
            .columns()
            .iter()
            .map(|frame| self.unpack_column(frame))
            .collect();
        let mut values = vec![Kb::ZERO; self.height * TABLE_WIDTH];
        for (row, cells) in values.chunks_mut(TABLE_WIDTH).enumerate() {
            fill_row(&columns, row, cells);
        }
        RowMajorMatrix::new(values, TABLE_WIDTH)
    }

    fn unpack_column(&self, frame: &[u8]) -> Vec<u8> {
        let bytes = zstd::bulk::decompress(frame, self.height * 4)
            .expect("a column this table packed unpacks");
        assert_eq!(
            bytes.len(),
            self.height * 4,
            "a column unpacks to its height"
        );
        bytes
    }

    /// The bytes the packed rows hold.
    #[cfg(test)]
    fn packed_len(&self) -> usize {
        self.columns().iter().map(Vec::capacity).sum()
    }
}

/// Row `row` of a table from its unpacked columns.
#[cfg(not(target_os = "zkvm"))]
fn fill_row(columns: &[Vec<u8>], row: usize, cells: &mut [Kb]) {
    use p3_field::PrimeCharacteristicRing;

    let at = row * 4;
    for (column, cell) in cells.iter_mut().enumerate() {
        let word = u32::from_le_bytes(columns[column][at..at + 4].try_into().expect("four bytes"));
        // A canonical value is below the modulus, so this takes it as it is.
        *cell = Kb::from_u32(word);
    }
}

/// Each column's canonical values, through zstd, in column order.
#[cfg(not(target_os = "zkvm"))]
fn pack_columns(rows: &RowMajorMatrix<Kb>) -> Vec<Vec<u8>> {
    use p3_field::PrimeField32;

    (0..TABLE_WIDTH)
        .map(|column| {
            let mut bytes = Vec::with_capacity(rows.height() * 4);
            for row in rows.values.as_chunks::<TABLE_WIDTH>().0 {
                bytes.extend_from_slice(&row[column].as_canonical_u32().to_le_bytes());
            }
            let mut frame =
                zstd::bulk::compress(&bytes, LEVEL).expect("zstd compresses a buffer in memory");
            // zstd leaves the frame in a buffer of the input's size or more: a table kept in it
            // would take as much memory as its rows.
            frame.shrink_to_fit();
            frame
        })
        .collect()
}

#[cfg(target_os = "zkvm")]
impl PackedRows {
    pub(crate) fn pack(rows: RowMajorMatrix<Kb>) -> Self {
        assert_eq!(
            rows.width(),
            TABLE_WIDTH,
            "a Global table is {TABLE_WIDTH} wide"
        );
        Self {
            height: rows.height(),
            rows,
        }
    }

    pub(crate) fn unpack(&self) -> RowMajorMatrix<Kb> {
        self.rows.clone()
    }

    pub(crate) fn unpack_on_this_thread(&self) -> RowMajorMatrix<Kb> {
        self.rows.clone()
    }
}

#[cfg(all(test, not(target_os = "zkvm")))]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use super::*;

    fn table(height: usize) -> RowMajorMatrix<Kb> {
        // Columns shaped like a table's: a constant, a climbing clock, small limbs, values that
        // use the whole field, and a multiplicity of -1 or +1.
        let values = (0..height)
            .flat_map(|r| {
                let r = r as u32;
                [
                    Kb::from_u32(7),
                    Kb::from_u32(1000 + 3 * r),
                    Kb::from_u32(r % 300),
                    Kb::ZERO,
                    Kb::from_u32(r >> 4),
                    Kb::from_u32(r.wrapping_mul(2_654_435_761) % (1 << 24)),
                    Kb::from_u32(r.wrapping_mul(40_503) % (1 << 24)),
                    Kb::from_u32(r & 0xffff),
                    Kb::from_u32(1 + r % 8),
                    if r.is_multiple_of(2) {
                        Kb::ONE
                    } else {
                        Kb::NEG_ONE
                    },
                ]
            })
            .collect();
        RowMajorMatrix::new(values, TABLE_WIDTH)
    }

    #[test]
    fn rows_unpack_to_what_was_packed() {
        for height in [0, 1, 2, 1000, 1 << 16] {
            let rows = table(height);
            let packed = PackedRows::pack(rows.clone());
            assert_eq!(packed.unpack(), rows, "height {height}");
        }
    }

    #[test]
    fn rows_pack_on_the_callers_thread_when_none_starts() {
        let rows = table(1000);
        let packed = PackedRows::packing_on(std::sync::Arc::new(rows.clone()), None);
        assert!(packed.packing.lock().unwrap().is_none());
        assert!(packed.columns.get().is_some(), "packed before it returns");
        assert_eq!(packed.unpack(), rows);
        assert_eq!(packed.unpack_on_this_thread(), rows);
    }

    #[test]
    fn rows_unpack_alike_on_one_thread() {
        let packed = PackedRows::pack(table(1 << 14));
        assert_eq!(packed.unpack_on_this_thread(), packed.unpack());
    }

    #[test]
    fn the_whole_field_round_trips() {
        // The largest canonical value, and values whose Montgomery form is large.
        let values = [Kb::NEG_ONE, Kb::ZERO, Kb::ONE, Kb::from_u32(0x7f00_0000)]
            .into_iter()
            .cycle()
            .take(TABLE_WIDTH * 4)
            .collect();
        let rows = RowMajorMatrix::new(values, TABLE_WIDTH);
        assert_eq!(PackedRows::pack(rows.clone()).unpack(), rows);
    }

    #[test]
    fn a_table_shaped_like_a_chunks_packs_smaller() {
        let rows = table(1 << 16);
        let raw = rows.values.len() * 4;
        let packed = PackedRows::pack(rows);
        assert!(
            packed.packed_len() * 2 < raw,
            "{} bytes packed from {raw}",
            packed.packed_len()
        );
    }
}
