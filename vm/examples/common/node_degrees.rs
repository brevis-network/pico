use pico_mle_core::air::symbolic::{SymbolicExpressionDag, SymbolicExpressionNode};

/// Degree of every DAG node. Compound nodes cache it, leaves do not.
pub(super) fn node_degrees<F: p3_field::Field>(dag: &SymbolicExpressionDag<F>) -> Vec<usize> {
    dag.nodes
        .iter()
        .map(|n| match n {
            SymbolicExpressionNode::Variable(v) => v.degree_multiple(),
            SymbolicExpressionNode::IsFirstRow
            | SymbolicExpressionNode::IsLastRow
            | SymbolicExpressionNode::IsTransition => 1,
            SymbolicExpressionNode::Constant(_) => 0,
            SymbolicExpressionNode::Add {
                degree_multiple, ..
            }
            | SymbolicExpressionNode::Sub {
                degree_multiple, ..
            }
            | SymbolicExpressionNode::Neg {
                degree_multiple, ..
            }
            | SymbolicExpressionNode::Mul {
                degree_multiple, ..
            } => *degree_multiple,
        })
        .collect()
}
