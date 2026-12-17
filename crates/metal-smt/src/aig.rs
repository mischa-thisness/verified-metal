//! Structurally hash-consed And-Inverter Graph (AIG) with constant folding,
//! identity/complement/absorption rewrites, and incremental Tseitin CNF emission.

use std::collections::HashMap;

/// Compact AIG edge: `(node_id << 1) | inverted_bit`.
///
/// Node `0` is always constant `FALSE`, so:
/// - `AigLit::FALSE == AigLit(0)`
/// - `AigLit::TRUE  == AigLit(1)`
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AigLit(pub u32);

impl AigLit {
    pub const FALSE: Self = Self(0);
    pub const TRUE: Self = Self(1);

    #[inline]
    pub const fn from_node(node_id: u32, inverted: bool) -> Self {
        Self((node_id << 1) | (inverted as u32))
    }

    #[inline]
    pub const fn not(self) -> Self {
        Self(self.0 ^ 1)
    }

    #[inline]
    pub const fn node_id(self) -> usize {
        (self.0 >> 1) as usize
    }

    #[inline]
    pub const fn is_inverted(self) -> bool {
        (self.0 & 1) != 0
    }

    #[inline]
    pub const fn is_false(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn is_true(self) -> bool {
        self.0 == 1
    }

    #[inline]
    pub const fn is_const(self) -> bool {
        self.0 <= 1
    }

    #[inline]
    pub const fn const_bool(self) -> Option<bool> {
        match self.0 {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

/// A node inside an [`Aig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AigNode {
    /// Constant `FALSE` at node index `0`.
    ConstFalse,
    /// Primary Boolean input variable.
    Input { id: u32 },
    /// Two-input AND gate with canonicalized children `lhs <= rhs`.
    And { lhs: AigLit, rhs: AigLit },
}

/// Structurally hash-consed And-Inverter Graph.
#[derive(Debug, Clone)]
pub struct Aig {
    nodes: Vec<AigNode>,
    and_table: HashMap<(AigLit, AigLit), AigLit>,
    input_count: u32,
    and_count: usize,
}

impl Default for Aig {
    fn default() -> Self {
        Self::new()
    }
}

impl Aig {
    /// Creates a new AIG pre-populated with node `0 = ConstFalse`.
    pub fn new() -> Self {
        Self {
            nodes: vec![AigNode::ConstFalse],
            and_table: HashMap::new(),
            input_count: 0,
            and_count: 0,
        }
    }

    /// Returns total node count (including node `0`).
    #[inline]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns total number of primary input nodes.
    #[inline]
    pub fn input_count(&self) -> u32 {
        self.input_count
    }

    /// Returns total number of hash-consed AND gates.
    #[inline]
    pub fn and_gate_count(&self) -> usize {
        self.and_count
    }

    /// Returns the node at `idx`.
    #[inline]
    pub fn node(&self, idx: usize) -> AigNode {
        self.nodes[idx]
    }

    /// Allocates a fresh primary Boolean input literal.
    pub fn new_input(&mut self) -> AigLit {
        let id = self.input_count;
        self.input_count += 1;
        let node_id = self.nodes.len() as u32;
        self.nodes.push(AigNode::Input { id });
        AigLit::from_node(node_id, false)
    }

    /// Constant Boolean literal.
    #[inline]
    pub const fn constant(&self, val: bool) -> AigLit {
        if val { AigLit::TRUE } else { AigLit::FALSE }
    }

    /// Logical negation (zero-cost inverted edge).
    #[inline]
    pub const fn not(&self, a: AigLit) -> AigLit {
        a.not()
    }

    /// Structurally hash-consed AND with constant folding, identity/complement,
    /// and 2-level absorption/subsumption rewrites.
    pub fn and(&mut self, a: AigLit, b: AigLit) -> AigLit {
        if a.is_false() || b.is_false() {
            return AigLit::FALSE;
        }
        if a.is_true() {
            return b;
        }
        if b.is_true() {
            return a;
        }
        if a == b {
            return a;
        }
        if a == b.not() {
            return AigLit::FALSE;
        }

        let (x, y) = if a.0 <= b.0 { (a, b) } else { (b, a) };

        // 2-level local absorption & contradiction checks.
        if let Some(simplified) = self.try_absorb(x, y) {
            return simplified;
        }
        if let Some(simplified) = self.try_absorb(y, x) {
            return simplified;
        }

        if let Some(&existing) = self.and_table.get(&(x, y)) {
            return existing;
        }

        let node_id = self.nodes.len() as u32;
        self.nodes.push(AigNode::And { lhs: x, rhs: y });
        self.and_count += 1;
        let lit = AigLit::from_node(node_id, false);
        self.and_table.insert((x, y), lit);
        lit
    }

    #[inline]
    fn try_absorb(&self, gate: AigLit, other: AigLit) -> Option<AigLit> {
        if let AigNode::And { lhs, rhs } = self.nodes[gate.node_id()] {
            if !gate.is_inverted() {
                // (lhs & rhs) & lhs == (lhs & rhs)
                if other == lhs || other == rhs {
                    return Some(gate);
                }
                // (lhs & rhs) & !lhs == FALSE
                if other == lhs.not() || other == rhs.not() {
                    return Some(AigLit::FALSE);
                }
            } else {
                // !(lhs & rhs) & !lhs == !lhs
                if other == lhs.not() || other == rhs.not() {
                    return Some(other);
                }
            }
        }
        None
    }

    /// Logical OR via De Morgan's law.
    #[inline]
    pub fn or(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.and(a.not(), b.not()).not()
    }

    /// Logical XOR with constant/identity/complement shortcuts.
    pub fn xor(&mut self, a: AigLit, b: AigLit) -> AigLit {
        if a.is_false() {
            return b;
        }
        if b.is_false() {
            return a;
        }
        if a.is_true() {
            return b.not();
        }
        if b.is_true() {
            return a.not();
        }
        if a == b {
            return AigLit::FALSE;
        }
        if a == b.not() {
            return AigLit::TRUE;
        }
        let t1 = self.and(a, b.not());
        let t2 = self.and(a.not(), b);
        self.or(t1, t2)
    }

    /// Logical equivalence (`a <-> b`).
    #[inline]
    pub fn iff(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.xor(a, b).not()
    }

    /// Logical implication (`a -> b`).
    #[inline]
    pub fn implies(&mut self, a: AigLit, b: AigLit) -> AigLit {
        self.or(a.not(), b)
    }

    /// If-then-else multiplexer (`if cond { then_b } else { else_b }`).
    pub fn ite(&mut self, cond: AigLit, then_b: AigLit, else_b: AigLit) -> AigLit {
        if cond.is_true() {
            return then_b;
        }
        if cond.is_false() {
            return else_b;
        }
        if then_b == else_b {
            return then_b;
        }
        if then_b.is_true() {
            return self.or(cond, else_b);
        }
        if then_b.is_false() {
            return self.and(cond.not(), else_b);
        }
        if else_b.is_true() {
            return self.implies(cond, then_b);
        }
        if else_b.is_false() {
            return self.and(cond, then_b);
        }
        if then_b == else_b.not() {
            return self.xor(cond, else_b);
        }
        let t = self.and(cond, then_b);
        let e = self.and(cond.not(), else_b);
        self.or(t, e)
    }

    /// Balanced binary AND-reduction of a slice of literals.
    pub fn and_many(&mut self, lits: &[AigLit]) -> AigLit {
        if lits.is_empty() {
            return AigLit::TRUE;
        }
        let mut layer: Vec<AigLit> = Vec::with_capacity(lits.len());
        for &l in lits {
            if l.is_false() {
                return AigLit::FALSE;
            }
            if !l.is_true() {
                layer.push(l);
            }
        }
        if layer.is_empty() {
            return AigLit::TRUE;
        }
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            let mut i = 0;
            while i + 1 < layer.len() {
                let c = self.and(layer[i], layer[i + 1]);
                if c.is_false() {
                    return AigLit::FALSE;
                }
                next.push(c);
                i += 2;
            }
            if i < layer.len() {
                next.push(layer[i]);
            }
            layer = next;
        }
        layer[0]
    }

    /// Balanced binary OR-reduction of a slice of literals.
    pub fn or_many(&mut self, lits: &[AigLit]) -> AigLit {
        if lits.is_empty() {
            return AigLit::FALSE;
        }
        let mut negated = Vec::with_capacity(lits.len());
        for &l in lits {
            if l.is_true() {
                return AigLit::TRUE;
            }
            if !l.is_false() {
                negated.push(l.not());
            }
        }
        self.and_many(&negated).not()
    }

    /// Evaluates every AIG node in a single linear bottom-up pass using `input_val`.
    pub fn eval_all(&self, mut input_val: impl FnMut(usize) -> bool) -> Vec<bool> {
        let mut vals = vec![false; self.nodes.len()];
        for (idx, &node) in self.nodes.iter().enumerate() {
            vals[idx] = match node {
                AigNode::ConstFalse => false,
                AigNode::Input { .. } => input_val(idx),
                AigNode::And { lhs, rhs } => {
                    let lv = vals[lhs.node_id()] ^ lhs.is_inverted();
                    let rv = vals[rhs.node_id()] ^ rhs.is_inverted();
                    lv && rv
                }
            };
        }
        vals
    }

    /// Evaluates a single [`AigLit`] against precomputed node values from [`Self::eval_all`].
    #[inline]
    pub fn eval_lit_from_table(lit: AigLit, vals: &[bool]) -> bool {
        vals[lit.node_id()] ^ lit.is_inverted()
    }
}

/// Incremental Tseitin CNF encoder mapping AIG nodes to 1-based DIMACS SAT variables.
#[derive(Debug, Default, Clone)]
pub struct TseitinEncoder {
    /// `node_to_var[node_id] == 0` means not yet encoded; otherwise 1-based DIMACS var.
    node_to_var: Vec<u32>,
    num_vars: u32,
}

impl TseitinEncoder {
    pub fn new() -> Self {
        Self::default()
    }

    /// Total number of SAT variables allocated so far (1-based `1..=num_vars`).
    #[inline]
    pub fn num_vars(&self) -> u32 {
        self.num_vars
    }

    /// Returns the 1-based DIMACS variable assigned to `node_id`, if encoded.
    #[inline]
    pub fn node_sat_var(&self, node_id: usize) -> Option<u32> {
        self.node_to_var
            .get(node_id)
            .copied()
            .filter(|&v| v != 0)
    }

    /// Ensures the reachable subgraph of `root` is Tseitin-encoded and emits a
    /// unit clause asserting `root == true` (or the empty clause if `root == FALSE`).
    ///
    /// Returns the exact clause IDs returned by `emit_clause`.
    pub fn assert_lit(
        &mut self,
        aig: &Aig,
        root: AigLit,
        emit_clause: &mut impl FnMut(&[i32]) -> u32,
    ) -> Vec<u32> {
        let mut emitted = Vec::new();
        if root.is_true() {
            return emitted;
        }
        if root.is_false() {
            emitted.push(emit_clause(&[]));
            return emitted;
        }

        if self.node_to_var.len() < aig.node_count() {
            self.node_to_var.resize(aig.node_count(), 0);
        }

        // Iterative post-order traversal over unencoded nodes reachable from `root`.
        let mut stack: Vec<(usize, bool)> = vec![(root.node_id(), false)];
        while let Some((nid, expanded)) = stack.pop() {
            if self.node_to_var[nid] != 0 {
                continue;
            }
            match aig.node(nid) {
                AigNode::ConstFalse => unreachable!("non-constant AIG nodes never reference ConstFalse"),
                AigNode::Input { .. } => {
                    self.num_vars += 1;
                    self.node_to_var[nid] = self.num_vars;
                }
                AigNode::And { lhs, rhs } => {
                    if !expanded {
                        stack.push((nid, true));
                        if self.node_to_var[rhs.node_id()] == 0 {
                            stack.push((rhs.node_id(), false));
                        }
                        if self.node_to_var[lhs.node_id()] == 0 {
                            stack.push((lhs.node_id(), false));
                        }
                    } else {
                        self.num_vars += 1;
                        let z_var = self.num_vars;
                        self.node_to_var[nid] = z_var;

                        let z = z_var as i32;
                        let a = self.sat_lit(lhs);
                        let b = self.sat_lit(rhs);

                        // Tseitin equivalence: z <-> (a & b)
                        emitted.push(emit_clause(&[-z, a]));
                        emitted.push(emit_clause(&[-z, b]));
                        emitted.push(emit_clause(&[z, -a, -b]));
                    }
                }
            }
        }

        let root_lit = self.sat_lit(root);
        emitted.push(emit_clause(&[root_lit]));
        emitted
    }

    #[inline]
    fn sat_lit(&self, lit: AigLit) -> i32 {
        let var = self.node_to_var[lit.node_id()] as i32;
        debug_assert!(var > 0);
        if lit.is_inverted() { -var } else { var }
    }
}
