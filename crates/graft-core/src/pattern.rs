//! Compact, zero-dependency, linear-time pattern engine.
//!
//! Two bounded matchers live here:
//!
//! * [`Regex`] — a Thompson NFA simulator for a safe subset of regular
//!   expressions (literals, `.`, `*`, `+`, `?`, `^`, `$`, character classes
//!   `[a-z0-9]`, `\d`/`\w`/`\s`, alternation `|`, grouping and bounded
//!   repeats `{n,m}`). Thompson NFA simulation never backtracks, so every
//!   match attempt is `O(pattern × text)` with state bounded by the compiled
//!   program — there is no ReDoS surface.
//! * [`glob_match`] — a rolling-DP glob matcher supporting `*` (no `/`),
//!   `?`, `[...]` and `**` (crosses `/`).

use thiserror::Error;

/// Pattern compilation error.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("invalid scan pattern {pattern:?}: {detail}")]
pub struct PatternError {
    pub pattern: String,
    pub detail: String,
}

impl PatternError {
    fn new(pattern: &str, detail: impl std::fmt::Display) -> Self {
        Self {
            pattern: pattern.to_string(),
            detail: detail.to_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// Character sets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CharSet([u64; 4]);

impl CharSet {
    const EMPTY: Self = Self([0; 4]);
    const ALL: Self = Self([u64::MAX; 4]);

    fn insert(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    fn insert_range(&mut self, lo: u8, hi: u8) {
        let (lo, hi) = if lo <= hi { (lo, hi) } else { (hi, lo) };
        for b in lo..=hi {
            self.insert(b);
        }
    }

    fn invert(&mut self) {
        for word in &mut self.0 {
            *word = !*word;
        }
    }

    fn any() -> Self {
        let mut set = Self::ALL;
        set.0[(b'\n' >> 6) as usize] &= !(1u64 << (b'\n' & 63));
        set
    }

    fn literal(b: u8) -> Self {
        let mut set = Self::EMPTY;
        set.insert(b);
        set
    }

    fn insert_shorthand(&mut self, kind: u8) -> Result<(), PatternError> {
        match kind {
            b'd' => self.insert_range(b'0', b'9'),
            b'w' => {
                self.insert_range(b'0', b'9');
                self.insert_range(b'A', b'Z');
                self.insert_range(b'a', b'z');
                self.insert(b'_');
            }
            b's' => {
                self.insert_range(b'\t', b'\r');
                self.insert(b' ');
            }
            _ => {
                return Err(PatternError::new(
                    "",
                    format!("unsupported escape \\{}", kind as char),
                ));
            }
        }
        Ok(())
    }

    fn shorthand(kind: u8) -> Result<Self, PatternError> {
        let mut set = Self::EMPTY;
        match kind {
            b'd' | b'w' | b's' => set.insert_shorthand(kind)?,
            b'D' | b'W' | b'S' => {
                set.insert_shorthand(kind.to_ascii_lowercase())?;
                set.invert();
            }
            _ => {
                return Err(PatternError::new(
                    "",
                    format!("unsupported escape \\{}", kind as char),
                ));
            }
        }
        Ok(set)
    }

    fn contains(self, b: u8) -> bool {
        (self.0[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
    }
}

// ---------------------------------------------------------------------------
// AST
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Ast {
    Empty,
    Char(CharSet),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Star(Box<Ast>),
    Plus(Box<Ast>),
    Optional(Box<Ast>),
    Repeat {
        node: Box<Ast>,
        min: u32,
        max: Option<u32>,
    },
    StartAnchor,
    EndAnchor,
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

const MAX_REPEAT: u32 = 256;
const MAX_PROGRAM: usize = 8192;
/// Maximum nesting depth of groups/quantifiers accepted by the parser.
const MAX_DEPTH: usize = 64;
/// Maximum number of AST nodes accepted by the parser.
const MAX_NODES: usize = 4096;

struct Parser<'a> {
    pattern: &'a str,
    b: &'a [u8],
    pos: usize,
    depth: usize,
    nodes: usize,
}

impl<'a> Parser<'a> {
    fn new(pattern: &'a str) -> Self {
        Self {
            pattern,
            b: pattern.as_bytes(),
            pos: 0,
            depth: 0,
            nodes: 0,
        }
    }

    fn count_node(&mut self) -> Result<(), PatternError> {
        self.nodes = self.nodes.saturating_add(1);
        if self.nodes > MAX_NODES {
            return Err(PatternError::new(
                self.pattern,
                format!("pattern has too many AST nodes (max {MAX_NODES})"),
            ));
        }
        Ok(())
    }

    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.pos += 1;
        Some(c)
    }

    fn parse(mut self) -> Result<Ast, PatternError> {
        let ast = self.parse_alt()?;
        if self.pos != self.b.len() {
            return Err(PatternError::new(
                self.pattern,
                format!("unexpected byte at position {}", self.pos),
            ));
        }
        Ok(ast)
    }

    fn parse_alt(&mut self) -> Result<Ast, PatternError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some(b'|') {
            self.bump();
            branches.push(self.parse_concat()?);
        }
        if branches.len() == 1 {
            Ok(branches.pop().expect("one branch"))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast, PatternError> {
        let mut nodes = Vec::new();
        while let Some(c) = self.peek() {
            if c == b'|' || c == b')' {
                break;
            }
            nodes.push(self.parse_quantified()?);
        }
        if nodes.is_empty() {
            Ok(Ast::Empty)
        } else if nodes.len() == 1 {
            Ok(nodes.pop().expect("one node"))
        } else {
            Ok(Ast::Concat(nodes))
        }
    }

    fn parse_quantified(&mut self) -> Result<Ast, PatternError> {
        let atom = self.parse_atom()?;
        match self.peek() {
            Some(b'*') => {
                self.bump();
                self.count_node()?;
                Ok(Ast::Star(Box::new(atom)))
            }
            Some(b'+') => {
                self.bump();
                self.count_node()?;
                Ok(Ast::Plus(Box::new(atom)))
            }
            Some(b'?') => {
                self.bump();
                self.count_node()?;
                Ok(Ast::Optional(Box::new(atom)))
            }
            Some(b'{') => self.parse_repeat_on(atom),
            _ => Ok(atom),
        }
    }

    fn parse_repeat_on(&mut self, atom: Ast) -> Result<Ast, PatternError> {
        let start = self.pos;
        self.bump(); // `{`
        let Some(min) = self.parse_count() else {
            self.pos = start;
            return Ok(Ast::Concat(vec![atom, Ast::Char(CharSet::literal(b'{'))]));
        };
        let min = min.min(MAX_REPEAT);
        let mut max: Option<u32> = Some(min);
        if self.peek() == Some(b',') {
            self.bump();
            max = self.parse_count().map(|m| m.min(MAX_REPEAT));
        }
        if self.peek() != Some(b'}') {
            self.pos = start;
            return Ok(Ast::Concat(vec![atom, Ast::Char(CharSet::literal(b'{'))]));
        }
        self.bump();
        self.count_node()?;
        Ok(Ast::Repeat {
            node: Box::new(atom),
            min,
            max,
        })
    }

    fn parse_count(&mut self) -> Option<u32> {
        let start = self.pos;
        let mut n: u32 = 0;
        let mut digits = 0;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                n = n.saturating_mul(10).saturating_add(u32::from(c - b'0'));
                digits += 1;
                self.bump();
            } else {
                break;
            }
        }
        if digits == 0 {
            self.pos = start;
            None
        } else {
            Some(n)
        }
    }

    fn parse_atom(&mut self) -> Result<Ast, PatternError> {
        self.count_node()?;
        let Some(c) = self.bump() else {
            return Ok(Ast::Empty);
        };
        match c {
            b'(' => {
                if self.depth >= MAX_DEPTH {
                    return Err(PatternError::new(
                        self.pattern,
                        format!("group nesting too deep (max {MAX_DEPTH})"),
                    ));
                }
                self.depth += 1;
                let ast = self.parse_alt();
                self.depth -= 1;
                let ast = ast?;
                if self.bump() != Some(b')') {
                    return Err(PatternError::new(
                        self.pattern,
                        "unclosed group".to_string(),
                    ));
                }
                Ok(ast)
            }
            b'^' => Ok(Ast::StartAnchor),
            b'$' => Ok(Ast::EndAnchor),
            b'.' => Ok(Ast::Char(CharSet::any())),
            b'[' => self.parse_class(),
            b'\\' => self.parse_escape(),
            b'*' | b'+' | b'?' | b')' | b'|' => Ok(Ast::Char(CharSet::literal(c))),
            b'{' => Ok(Ast::Char(CharSet::literal(b'{'))),
            _ => Ok(Ast::Char(CharSet::literal(c))),
        }
    }

    fn parse_escape(&mut self) -> Result<Ast, PatternError> {
        let Some(e) = self.bump() else {
            return Err(PatternError::new(
                self.pattern,
                "trailing backslash".to_string(),
            ));
        };
        match e {
            b'd' | b'w' | b's' | b'D' | b'W' | b'S' => Ok(Ast::Char(CharSet::shorthand(e)?)),
            b'n' => Ok(Ast::Char(CharSet::literal(b'\n'))),
            b't' => Ok(Ast::Char(CharSet::literal(b'\t'))),
            b'r' => Ok(Ast::Char(CharSet::literal(b'\r'))),
            _ => Ok(Ast::Char(CharSet::literal(e))),
        }
    }

    fn parse_class(&mut self) -> Result<Ast, PatternError> {
        let mut negated = false;
        if self.peek() == Some(b'^') || self.peek() == Some(b'!') {
            negated = true;
            self.bump();
        }
        let mut set = CharSet::EMPTY;
        // A `]` immediately after `[` or `[^` is a literal member.
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return Err(PatternError::new(self.pattern, "unclosed character class"));
            };
            if c == b']' && !first {
                self.bump();
                if negated {
                    set.invert();
                }
                return Ok(Ast::Char(set));
            }
            first = false;
            self.bump();
            let lo = if c == b'\\' {
                match self.bump() {
                    Some(esc @ (b'd' | b'w' | b's')) => {
                        set.insert_shorthand(esc)?;
                        continue;
                    }
                    Some(b'n') => b'\n',
                    Some(b't') => b'\t',
                    Some(e) => e,
                    None => {
                        return Err(PatternError::new(self.pattern, "bad class escape"));
                    }
                }
            } else {
                c
            };
            let range_next =
                self.peek() == Some(b'-') && self.b.get(self.pos + 1).is_some_and(|&n| n != b']');
            if range_next {
                self.bump(); // '-'
                let hi_raw = self.bump().unwrap_or(b'-');
                let hi = if hi_raw == b'\\' {
                    match self.bump() {
                        Some(b'n') => b'\n',
                        Some(b't') => b'\t',
                        Some(e) => e,
                        None => hi_raw,
                    }
                } else {
                    hi_raw
                };
                set.insert_range(lo, hi);
            } else {
                set.insert(lo);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Bytecode (continuation-passing compilation)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Inst {
    Char { set: CharSet, next: usize },
    Split { first: usize, second: usize },
    AnchorStart { next: usize },
    AnchorEnd { next: usize },
    Match,
}

struct Compiler {
    prog: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, inst: Inst) -> usize {
        let pc = self.prog.len();
        self.prog.push(inst);
        pc
    }

    /// Compile `ast` such that every path through it continues at `cont`.
    /// Returns the entry PC.
    fn compile(&mut self, ast: &Ast, cont: usize) -> Result<usize, PatternError> {
        match ast {
            Ast::Empty => Ok(cont),
            Ast::Char(set) => Ok(self.emit(Inst::Char {
                set: *set,
                next: cont,
            })),
            Ast::StartAnchor => Ok(self.emit(Inst::AnchorStart { next: cont })),
            Ast::EndAnchor => Ok(self.emit(Inst::AnchorEnd { next: cont })),
            Ast::Concat(nodes) => {
                let mut c = cont;
                for node in nodes.iter().rev() {
                    c = self.compile(node, c)?;
                }
                Ok(c)
            }
            Ast::Alt(branches) => {
                // Build the branch chain iteratively so long alternations never
                // recurse deeply during compilation.
                let mut second_cont = cont;
                for branch in branches.iter().rev() {
                    let split = self.emit(Inst::Split {
                        first: 0,
                        second: second_cont,
                    });
                    let first = self.compile(branch, cont)?;
                    if let Inst::Split { first: f, .. } = &mut self.prog[split] {
                        *f = first;
                    }
                    second_cont = split;
                }
                Ok(second_cont)
            }
            Ast::Star(node) => {
                let split = self.emit(Inst::Split {
                    first: 0,
                    second: cont,
                });
                let body = self.compile(node, split)?;
                if let Inst::Split { first, .. } = &mut self.prog[split] {
                    *first = body;
                }
                Ok(split)
            }
            Ast::Plus(node) => {
                let split = self.emit(Inst::Split {
                    first: 0,
                    second: cont,
                });
                let body = self.compile(node, split)?;
                if let Inst::Split { first, .. } = &mut self.prog[split] {
                    *first = body;
                }
                Ok(body)
            }
            Ast::Optional(node) => {
                let split = self.emit(Inst::Split {
                    first: 0,
                    second: cont,
                });
                let body = self.compile(node, cont)?;
                if let Inst::Split { first, .. } = &mut self.prog[split] {
                    *first = body;
                }
                Ok(split)
            }
            Ast::Repeat { node, min, max } => {
                let optional_copies = match max {
                    Some(m) => m.saturating_sub(*min),
                    None => 0, // `{n,}` compiles to n copies + one star
                };
                if *min > MAX_REPEAT || optional_copies > MAX_REPEAT {
                    return Err(PatternError::new("", "repeat bound too large"));
                }
                let mut expanded: Vec<Ast> = Vec::new();
                for _ in 0..*min {
                    expanded.push((**node).clone());
                }
                match max {
                    Some(m) => {
                        for _ in *min..*m {
                            expanded.push(Ast::Optional(node.clone()));
                        }
                    }
                    None => expanded.push(Ast::Star(node.clone())),
                }
                let concat = Ast::Concat(expanded);
                let entry = self.compile(&concat, cont)?;
                if self.prog.len() > MAX_PROGRAM {
                    return Err(PatternError::new("", "pattern program too large"));
                }
                Ok(entry)
            }
        }
    }
}

/// A compiled safe regular expression.
#[derive(Debug, Clone)]
pub struct Regex {
    prog: Vec<Inst>,
    entry: usize,
}

impl Regex {
    /// Compile a pattern into a bounded-state NFA program.
    pub fn compile(pattern: &str) -> Result<Self, PatternError> {
        let ast = Parser::new(pattern).parse()?;
        let mut compiler = Compiler { prog: Vec::new() };
        // PC 0 is the terminal match state used as the top-level continuation.
        let match_pc = compiler.emit(Inst::Match);
        let entry = compiler.compile(&ast, match_pc)?;
        if compiler.prog.len() > MAX_PROGRAM {
            return Err(PatternError::new(
                pattern,
                "pattern too complex".to_string(),
            ));
        }
        Ok(Self {
            prog: compiler.prog,
            entry,
        })
    }

    /// True if the pattern matches anywhere in `text` (unanchored search;
    /// `^`/`$` anchor to line boundaries).
    #[must_use]
    pub fn is_match(&self, text: &str) -> bool {
        let bytes = text.as_bytes();
        let n = self.prog.len();
        let mut seen = vec![0u64; n];
        let mut generation: u64 = 0;
        let mut active: Vec<usize> = Vec::new();
        let mut found = false;

        let close = |list: &mut Vec<usize>,
                     pc: usize,
                     pos: usize,
                     seen: &mut [u64],
                     wave: u64,
                     found: &mut bool| {
            let mut stack = vec![pc];
            while let Some(cur) = stack.pop() {
                if cur >= self.prog.len() || seen[cur] == wave {
                    continue;
                }
                seen[cur] = wave;
                match &self.prog[cur] {
                    Inst::Split { first, second } => {
                        stack.push(*first);
                        stack.push(*second);
                    }
                    Inst::AnchorStart { next } => {
                        if pos == 0 {
                            stack.push(*next);
                        }
                    }
                    Inst::AnchorEnd { next } => {
                        if pos == bytes.len() {
                            stack.push(*next);
                        }
                    }
                    Inst::Match => *found = true,
                    Inst::Char { .. } => list.push(cur),
                }
            }
        };

        generation += 1;
        close(
            &mut active,
            self.entry,
            0,
            &mut seen,
            generation,
            &mut found,
        );
        if found {
            return true;
        }

        for (idx, b) in bytes.iter().enumerate() {
            let mut next: Vec<usize> = Vec::new();
            generation += 1;
            let pos = idx + 1;
            for pc in active.drain(..) {
                if let Inst::Char { set, next: out } = &self.prog[pc]
                    && set.contains(*b)
                {
                    close(&mut next, *out, pos, &mut seen, generation, &mut found);
                }
            }
            // Unanchored search may begin at this position.
            close(
                &mut next, self.entry, pos, &mut seen, generation, &mut found,
            );
            if found {
                return true;
            }
            active = next;
        }
        false
    }
}

// ---------------------------------------------------------------------------
// Glob matcher (`*` != `/`, `**` crosses `/`)
// ---------------------------------------------------------------------------

/// Match a slash-separated path against a glob pattern.
#[must_use]
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let p: Vec<u8> = pattern.as_bytes().to_vec();
    let n: Vec<u8> = path.as_bytes().to_vec();
    let mut prev = vec![false; n.len() + 1];
    prev[0] = true;
    let mut i = 0;
    while i < p.len() {
        let double_star = i + 1 < p.len() && p[i] == b'*' && p[i + 1] == b'*';
        if double_star {
            let mut cur = vec![false; n.len() + 1];
            for j in 0..=n.len() {
                cur[j] = prev[j] || (j > 0 && cur[j - 1]);
            }
            i += 2;
            if i < p.len() && p[i] == b'/' {
                i += 1;
            }
            prev = cur;
            continue;
        }
        if p[i] == b'*' {
            let mut cur = vec![false; n.len() + 1];
            cur[0] = prev[0]; // `*` may match the empty string
            for j in 1..=n.len() {
                cur[j] = prev[j] || (cur[j - 1] && n[j - 1] != b'/');
            }
            i += 1;
            prev = cur;
            continue;
        }
        let mut cur = vec![false; n.len() + 1];
        match p[i] {
            b'?' => {
                for j in 1..=n.len() {
                    cur[j] = prev[j - 1] && n[j - 1] != b'/';
                }
            }
            b'[' => {
                let (set, advance) = parse_glob_class(&p, i);
                for j in 1..=n.len() {
                    cur[j] = prev[j - 1] && n[j - 1] != b'/' && set.contains(n[j - 1]);
                }
                i += advance;
                prev = cur;
                continue;
            }
            c => {
                for j in 1..=n.len() {
                    cur[j] = prev[j - 1] && n[j - 1] == c;
                }
            }
        }
        i += 1;
        prev = cur;
    }
    prev[n.len()]
}

fn parse_glob_class(p: &[u8], start: usize) -> (CharSet, usize) {
    let mut j = start + 1;
    let mut negated = false;
    if j < p.len() && (p[j] == b'^' || p[j] == b'!') {
        negated = true;
        j += 1;
    }
    let mut set = CharSet::EMPTY;
    let first = j;
    while j < p.len() {
        if p[j] == b']' && j != first {
            if negated {
                set.invert();
            }
            return (set, j - start + 1);
        }
        let lo = p[j];
        j += 1;
        if j + 1 < p.len() && p[j] == b'-' && p[j + 1] != b']' {
            j += 1;
            let hi = p[j];
            j += 1;
            set.insert_range(lo, hi);
        } else {
            set.insert(lo);
        }
    }
    (CharSet::literal(b'['), 1)
}

/// True when `path` is excluded by any whitelist glob.
#[must_use]
pub fn path_excluded(path: &str, globs: &[String]) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    for g in globs {
        if g.is_empty() {
            continue;
        }
        if let Some(prefix) = g.strip_suffix('/') {
            if path.starts_with(&format!("{prefix}/")) || path == prefix {
                return true;
            }
            continue;
        }
        if glob_match(g, path) || glob_match(g, base) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regex_literals_classes_and_anchors() {
        assert!(
            Regex::compile("ghp_[A-Za-z0-9]{20,}")
                .unwrap()
                .is_match("token ghp_0123456789abcdef0123456789abcdef done")
        );
        assert!(!Regex::compile("^abc$").unwrap().is_match("xabc"));
        assert!(Regex::compile("^abc$").unwrap().is_match("abc"));
        assert!(Regex::compile("a.c").unwrap().is_match("axc"));
        assert!(!Regex::compile("a.c").unwrap().is_match("a\nc"));
        assert!(Regex::compile("\\d{3}-\\w+").unwrap().is_match("421-x"));
        assert!(Regex::compile("foo|bar").unwrap().is_match("xxbar yy"));
        assert!(Regex::compile("(ab)+").unwrap().is_match("ababab"));
        assert!(Regex::compile("a{2,4}").unwrap().is_match("aaa"));
        assert!(Regex::compile("a{2,4}").unwrap().is_match("aaaaa")); // substring
        assert!(!Regex::compile("^a{2,4}$").unwrap().is_match("aaaaa")); // exact bound
        assert!(!Regex::compile("a{2,4}").unwrap().is_match("a"));
        assert!(
            Regex::compile("CUSTOM-[A-Z0-9]{8}")
                .unwrap()
                .is_match("CUSTOM-AB12CD34")
        );
    }

    #[test]
    fn regex_has_no_backtracking_blowup() {
        let r = Regex::compile("(a+)+$").unwrap();
        let text = "a".repeat(40) + "!";
        assert!(!r.is_match(&text));
        let r2 = Regex::compile("(a|a)*$").unwrap();
        assert!(r2.is_match(&"a".repeat(60)));
    }

    #[test]
    fn regex_rejects_excessive_nesting() {
        let deep = format!("{}a{}", "(".repeat(5000), ")".repeat(5000));
        let err = Regex::compile(&deep).unwrap_err();
        assert!(err.detail.contains("too deep"), "unexpected error: {err}");
        let many = "a".repeat(5000);
        let err2 = Regex::compile(&many).unwrap_err();
        assert!(
            err2.detail.contains("too many AST nodes"),
            "unexpected error: {err2}"
        );
    }

    #[test]
    fn glob_star_and_doublestar() {
        assert!(glob_match("*.rs", "main.rs"));
        assert!(!glob_match("*.rs", "src/main.rs"));
        assert!(glob_match("**/*.rs", "src/main.rs"));
        assert!(glob_match("**/*.rs", "a/b/c/main.rs"));
        assert!(glob_match("vendor/**", "vendor/x/y.bin"));
        assert!(glob_match("docs/allowed/*", "docs/allowed/f.txt"));
        assert!(!glob_match("docs/allowed/*", "docs/allowed/sub/f.txt"));
        assert!(path_excluded("whitelist/x.txt", &["whitelist/**".into()]));
        assert!(path_excluded("a/b/c", &["**/c".into()]));
        assert!(!path_excluded("a/b/d", &["**/c".into()]));
    }

    #[test]
    fn charset_bitmap_ranges_negated_any_and_shorthands() {
        let any = CharSet::any();
        for b in 0u8..=255 {
            assert_eq!(any.contains(b), b != b'\n', "dot semantics failed for {b}");
        }
        // Normal and reversed ranges, plus leading literal `]`.
        assert!(
            Regex::compile("^[a-f0-9]+$")
                .unwrap()
                .is_match("deadbeef09")
        );
        assert!(!Regex::compile("^[a-f0-9]+$").unwrap().is_match("xyz"));
        assert!(Regex::compile("^[z-a]$").unwrap().is_match("m"));
        assert!(Regex::compile("^[]a]$").unwrap().is_match("]"));
        assert!(Regex::compile("^[]a]$").unwrap().is_match("a"));
        // Negated regex and glob classes.
        assert!(Regex::compile("^[^0-9]+$").unwrap().is_match("abc_"));
        assert!(!Regex::compile("^[^0-9]+$").unwrap().is_match("ab3"));
        assert!(Regex::compile("^[!a-z]$").unwrap().is_match("7"));
        assert!(!Regex::compile("^[!a-z]$").unwrap().is_match("k"));
        assert!(glob_match("file[!0-9].txt", "filea.txt"));
        assert!(!glob_match("file[!0-9].txt", "file5.txt"));
        assert!(glob_match("file[0-9].txt", "file5.txt"));
        // Positive and negated shorthands.
        assert!(Regex::compile(r"^\D+$").unwrap().is_match("abc"));
        assert!(!Regex::compile(r"^\D+$").unwrap().is_match("a1c"));
        assert!(Regex::compile(r"^\W+$").unwrap().is_match("!- "));
        assert!(!Regex::compile(r"^\W+$").unwrap().is_match("a"));
        assert!(Regex::compile(r"^\S+$").unwrap().is_match("abc123"));
        assert!(!Regex::compile(r"^\S+$").unwrap().is_match("a b"));
    }
}
