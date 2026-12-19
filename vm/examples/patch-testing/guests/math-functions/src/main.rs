//! The C math functions that return a second value through a pointer, called as C code linked
//! into a guest calls them.
//!
//! `pico-sdk`'s `libm` feature exports C math functions under their C names. Five of them, each in
//! an `f64` and an `f32` form, write a second result through a pointer argument: `frexp`, `modf`,
//! `sincos`, `remquo` and `lgamma_r`. They are declared below with their libc prototypes and
//! called through their C symbols on inputs the compiler cannot see. Each call checks the value
//! returned and the value written; what the pointer points at starts as [`UNWRITTEN`], which no
//! answer equals, so a function that never writes through it fails.
//!
//! `main` returns 0 when every case holds, and otherwise the number of the first function that
//! fails, after printing to stderr the first failing case of each function that fails: 1 `frexp`,
//! 2 `frexpf`, 3 `modf`, 4 `modff`, 5 `sincos`, 6 `sincosf`, 7 `remquo`, 8 `remquof`, 9 `lgamma_r`,
//! 10 `lgammaf_r`.
//! `sdk/prover/src/tests/math_functions.rs` runs it; the built ELF ships as
//! `perf/bench_data/rv64/math-functions-elf`.

#![no_main]
pico_sdk::entrypoint!(main);

use core::{ffi::c_int, hint::black_box};

extern "C" {
    fn frexp(x: f64, exp: *mut c_int) -> f64;
    fn frexpf(x: f32, exp: *mut c_int) -> f32;
    fn modf(x: f64, iptr: *mut f64) -> f64;
    fn modff(x: f32, iptr: *mut f32) -> f32;
    fn sincos(x: f64, sin: *mut f64, cos: *mut f64);
    fn sincosf(x: f32, sin: *mut f32, cos: *mut f32);
    fn remquo(x: f64, y: f64, quo: *mut c_int) -> f64;
    fn remquof(x: f32, y: f32, quo: *mut c_int) -> f32;
    fn lgamma_r(x: f64, sign: *mut c_int) -> f64;
    fn lgammaf_r(x: f32, sign: *mut c_int) -> f32;
}

/// What every pointer argument points at before the call. An `i16`, which converts to `c_int`,
/// `f32` and `f64` alike without loss.
const UNWRITTEN: i16 = -999;

/// The five checks for one float type, on that type's C symbols. Each check has the name of the
/// `f64` function it covers, so the symbol it calls is named through `super`. `$tolerance` bounds
/// the error of the results that are not exact, the sines, cosines and logarithms: their cases are
/// written in `f64`, with inputs that `f32` holds exactly.
macro_rules! checks {
    ($module:ident, $float:ty, $tolerance:expr,
     $frexp:ident, $modf:ident, $sincos:ident, $remquo:ident, $lgamma_r:ident) => {
        mod $module {
            use super::*;

            fn near(result: $float, want: f64) -> bool {
                (f64::from(result) - want).abs() <= $tolerance
            }

            /// `x = mantissa * 2^exponent`, with the mantissa's magnitude in `[0.5, 1)`.
            pub fn frexp() -> Result<(), String> {
                let cases: [($float, $float, c_int); 3] =
                    [(8.0, 0.5, 4), (-3.0, -0.75, 2), (0.15625, 0.625, -2)];
                for (x, mantissa, exponent) in cases {
                    let mut exp = c_int::from(UNWRITTEN);
                    let returned = unsafe { super::$frexp(black_box(x), &mut exp) };
                    if (returned, exp) != (mantissa, exponent) {
                        return Err(format!(
                            "x {x}: returned {returned}, wrote {exp}; want {mantissa} and \
                             {exponent}"
                        ));
                    }
                }
                Ok(())
            }

            /// The fractional part is returned and the integral part written, each with `x`'s
            /// sign.
            pub fn modf() -> Result<(), String> {
                let cases: [($float, $float, $float); 3] =
                    [(2.75, 0.75, 2.0), (-3.5, -0.5, -3.0), (0.25, 0.25, 0.0)];
                for (x, fractional, integral) in cases {
                    let mut iptr = <$float>::from(UNWRITTEN);
                    let returned = unsafe { super::$modf(black_box(x), &mut iptr) };
                    if (returned, iptr) != (fractional, integral) {
                        return Err(format!(
                            "x {x}: returned {returned}, wrote {iptr}; want {fractional} and \
                             {integral}"
                        ));
                    }
                }
                Ok(())
            }

            /// Both results are written; nothing is returned.
            pub fn sincos() -> Result<(), String> {
                let cases: [(f64, f64, f64); 2] = [
                    (0.5, 0.479425538604203, 0.8775825618903728),
                    (-2.0, -0.9092974268256817, -0.4161468365471424),
                ];
                for (x, sine, cosine) in cases {
                    let mut sin = <$float>::from(UNWRITTEN);
                    let mut cos = <$float>::from(UNWRITTEN);
                    unsafe { super::$sincos(black_box(x as $float), &mut sin, &mut cos) };
                    if !near(sin, sine) || !near(cos, cosine) {
                        return Err(format!(
                            "x {x}: wrote {sin} and {cos}; want {sine} and {cosine}"
                        ));
                    }
                }
                Ok(())
            }

            /// `x - n * y` for the integer `n` nearest `x / y`; `n`, or its low bits with its
            /// sign, is written.
            pub fn remquo() -> Result<(), String> {
                let cases: [($float, $float, $float, c_int); 3] = [
                    (10.0, 3.0, 1.0, 3),
                    (11.0, 4.0, -1.0, 3),
                    (-10.0, 3.0, -1.0, -3),
                ];
                for (x, y, remainder, quotient) in cases {
                    let mut quo = c_int::from(UNWRITTEN);
                    let returned = unsafe { super::$remquo(black_box(x), black_box(y), &mut quo) };
                    if (returned, quo) != (remainder, quotient) {
                        return Err(format!(
                            "x {x}, y {y}: returned {returned}, wrote {quo}; want {remainder} \
                             and {quotient}"
                        ));
                    }
                }
                Ok(())
            }

            /// `ln |gamma(x)|` is returned and the sign of `gamma(x)` written: gamma is negative
            /// between -1 and 0, positive between -2 and -1 and above 0.
            pub fn lgamma_r() -> Result<(), String> {
                let cases: [(f64, f64, c_int); 3] = [
                    (-0.5, 1.2655121234846454, -1),
                    (-1.5, 0.8600470153764812, 1),
                    (3.0, 0.6931471805599453, 1),
                ];
                for (x, log_gamma, gamma_sign) in cases {
                    let mut sign = c_int::from(UNWRITTEN);
                    let returned = unsafe { super::$lgamma_r(black_box(x as $float), &mut sign) };
                    if !near(returned, log_gamma) || sign != gamma_sign {
                        return Err(format!(
                            "x {x}: returned {returned}, wrote {sign}; want {log_gamma} and \
                             {gamma_sign}"
                        ));
                    }
                }
                Ok(())
            }
        }
    };
}

checks!(double, f64, 1e-12, frexp, modf, sincos, remquo, lgamma_r);
checks!(single, f32, 1e-5, frexpf, modff, sincosf, remquof, lgammaf_r);

pub fn main() -> i32 {
    type Check = fn() -> Result<(), String>;
    let checks: [(&str, Check); 10] = [
        ("frexp", double::frexp),
        ("frexpf", single::frexp),
        ("modf", double::modf),
        ("modff", single::modf),
        ("sincos", double::sincos),
        ("sincosf", single::sincos),
        ("remquo", double::remquo),
        ("remquof", single::remquo),
        ("lgamma_r", double::lgamma_r),
        ("lgammaf_r", single::lgamma_r),
    ];
    let mut first_failure = 0;
    for (number, (name, check)) in (1..).zip(checks) {
        if let Err(case) = check() {
            eprintln!("{name} fails: {case}");
            if first_failure == 0 {
                first_failure = number;
            }
        }
    }
    first_failure
}
