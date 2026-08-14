use z3::ast::BV;
use z3::{Params, SatResult, Solver};

const SOLVER_TIMEOUT_MS: u32 = 500;

pub(crate) type ExprId = usize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BinaryOp {
    Add,
    Sub,
    Mul,
    And,
    Or,
    Xor,
    Shl,
    LogicalShr,
    ArithmeticShr,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum UnaryOp {
    Not,
    Neg,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Primitive {
    Add,
    Sub,
    And,
    Or,
    Xor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Proof {
    Equivalent(Primitive),
    NoMatch,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
enum Node {
    X,
    Y,
    Constant(u64),
    Binary(BinaryOp, ExprId, ExprId),
    Unary(UnaryOp, ExprId),
}

#[derive(Debug)]
pub(crate) struct ExprArena {
    nodes: Vec<Node>,
}

impl ExprArena {
    pub(crate) fn new() -> Self {
        Self {
            nodes: vec![Node::X, Node::Y],
        }
    }

    pub(crate) fn x(&self) -> ExprId {
        0
    }

    pub(crate) fn y(&self) -> ExprId {
        1
    }

    pub(crate) fn constant(&mut self, value: u64) -> ExprId {
        self.push(Node::Constant(value))
    }

    pub(crate) fn binary(&mut self, op: BinaryOp, left: ExprId, right: ExprId) -> ExprId {
        self.push(Node::Binary(op, left, right))
    }

    pub(crate) fn unary(&mut self, op: UnaryOp, value: ExprId) -> ExprId {
        self.push(Node::Unary(op, value))
    }

    fn push(&mut self, node: Node) -> ExprId {
        let id = self.nodes.len();
        self.nodes.push(node);
        id
    }
}

pub(crate) fn identify_primitive(
    arena: &ExprArena,
    root: ExprId,
    left: ExprId,
    right: ExprId,
    width: u32,
) -> Proof {
    if !matches!(width, 8 | 16 | 32 | 64)
        || [root, left, right]
            .iter()
            .any(|id| *id >= arena.nodes.len())
    {
        return Proof::NoMatch;
    }

    let Some(lowered) = lower(arena, width) else {
        return Proof::NoMatch;
    };
    let value = &lowered[root];
    let left = &lowered[left];
    let right = &lowered[right];
    let candidates = [
        (Primitive::Add, left.bvadd(right)),
        (Primitive::Sub, left.bvsub(right)),
        (Primitive::And, left.bvand(right)),
        (Primitive::Or, left.bvor(right)),
        (Primitive::Xor, left.bvxor(right)),
    ];
    let mut unknown = false;

    for (operation, candidate) in candidates {
        let mut params = Params::new();
        params.set_u32("timeout", SOLVER_TIMEOUT_MS);

        let solver = Solver::new();
        solver.set_params(&params);
        solver.assert(value.eq(&candidate).not());

        match solver.check() {
            SatResult::Unsat => return Proof::Equivalent(operation),
            SatResult::Unknown => unknown = true,
            SatResult::Sat => {}
        }
    }

    if unknown {
        Proof::Unknown
    } else {
        Proof::NoMatch
    }
}

fn lower(arena: &ExprArena, width: u32) -> Option<Vec<BV>> {
    let x = BV::new_const("mba_x", width);
    let y = BV::new_const("mba_y", width);
    let mut lowered: Vec<BV> = Vec::with_capacity(arena.nodes.len());

    for node in &arena.nodes {
        let value = match *node {
            Node::X => x.clone(),
            Node::Y => y.clone(),
            Node::Constant(value) => BV::from_u64(value, width),
            Node::Binary(op, left, right) => {
                let left = lowered.get(left)?;
                let right = lowered.get(right)?;

                match op {
                    BinaryOp::Add => left.bvadd(right),
                    BinaryOp::Sub => left.bvsub(right),
                    BinaryOp::Mul => left.bvmul(right),
                    BinaryOp::And => left.bvand(right),
                    BinaryOp::Or => left.bvor(right),
                    BinaryOp::Xor => left.bvxor(right),
                    BinaryOp::Shl => left.bvshl(right),
                    BinaryOp::LogicalShr => left.bvlshr(right),
                    BinaryOp::ArithmeticShr => left.bvashr(right),
                }
            }
            Node::Unary(op, value) => {
                let value = lowered.get(value)?;

                match op {
                    UnaryOp::Not => value.bvnot(),
                    UnaryOp::Neg => value.bvneg(),
                }
            }
        };

        lowered.push(value);
    }

    Some(lowered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proves_non_source_add_identity() {
        let mut arena = ExprArena::new();
        let xor = arena.binary(BinaryOp::Xor, arena.x(), arena.y());
        let and = arena.binary(BinaryOp::And, arena.x(), arena.y());
        let one = arena.constant(1);
        let carry = arena.binary(BinaryOp::Shl, and, one);
        let root = arena.binary(BinaryOp::Add, xor, carry);

        assert_eq!(
            identify_primitive(&arena, root, arena.x(), arena.y(), 64),
            Proof::Equivalent(Primitive::Add)
        );
    }

    #[test]
    fn rejects_expression_without_a_primitive_match() {
        let mut arena = ExprArena::new();
        let seven = arena.constant(7);
        let root = arena.binary(BinaryOp::Mul, arena.x(), seven);

        assert_eq!(
            identify_primitive(&arena, root, arena.x(), arena.y(), 32),
            Proof::NoMatch
        );
    }
}
