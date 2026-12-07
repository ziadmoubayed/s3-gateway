//! Pure authorization and planning decisions. Run the proofs with kani src/policy.rs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operation {
    GetObject,
}

pub const OPERATIONS: &[(&str, Operation)] = &[("GetObject", Operation::GetObject)];

pub fn operation(name: &str) -> Option<Operation> {
    OPERATIONS
        .iter()
        .find(|(s, _)| *s == name)
        .map(|(_, op)| *op)
}

pub struct Grant<'a> {
    pub user: &'a str,
    pub bucket: &'a str,
    pub expires: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Range {
    Full,
    From { first: u64, last: Option<u64> },
    Suffix(u64),
}

impl Range {
    pub fn resolve(self, size: u64) -> Option<std::ops::Range<u64>> {
        match self {
            Self::Full => Some(0..size),
            Self::From { first, last } if first < size => {
                let end = last.unwrap_or(size - 1).min(size - 1);
                (first <= end).then(|| first..end + 1)
            }
            Self::Suffix(n) if size > 0 && n > 0 => Some(size.saturating_sub(n)..size),
            _ => None,
        }
    }
}

pub fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 1024
        && key.split('/').all(|part| {
            !matches!(part, "" | "." | ".." | ".snapshot" | ".reserved")
                && !part.contains(['\\', ':'])
                && !part.chars().any(char::is_control)
        })
}

/// A decoded S3 key that can be joined to the configured HDFS root.
#[derive(Clone, Copy)]
pub struct ObjectKey<'a>(&'a str);

impl<'a> ObjectKey<'a> {
    pub fn parse(key: &'a str) -> Option<Self> {
        valid_key(key).then_some(Self(key))
    }
}

pub struct ReadPlan<'a> {
    user: &'a str,
    key: &'a str,
    pub range: Range,
}

impl ReadPlan<'_> {
    pub fn user(&self) -> &str {
        self.user
    }
    pub fn path(&self, root: &str) -> String {
        format!("{}/{}", root.trim_end_matches('/'), self.key)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    Denied,
    Expired,
    UnknownBucket,
    InvalidKey,
}

pub fn get_object<'a>(
    grant: &Grant<'a>,
    token_matches: bool,
    now: i64,
    bucket: &str,
    key: Option<ObjectKey<'a>>,
    range: Range,
) -> Result<ReadPlan<'a>, Rejection> {
    if !token_matches {
        return Err(Rejection::Denied);
    }
    if now >= grant.expires {
        return Err(Rejection::Expired);
    }
    if bucket != grant.bucket {
        return Err(Rejection::UnknownBucket);
    }
    let key = key.ok_or(Rejection::InvalidKey)?.0;
    Ok(ReadPlan {
        user: grant.user,
        key,
        range,
    })
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    fn get_object_identity_and_scope() {
        let user = if kani::any() { "alice" } else { "bob" };
        let bucket = if kani::any() { "a" } else { "b" };
        let token_matches = kani::any();
        let now = kani::any();
        let expires = kani::any();
        let key = if kani::any() {
            Some(ObjectKey("a/b"))
        } else {
            None
        };
        let grant = Grant {
            user,
            bucket: "a",
            expires,
        };
        let plan = get_object(&grant, token_matches, now, bucket, key, Range::Full);
        assert_eq!(
            plan.is_ok(),
            token_matches && now < expires && bucket == "a" && key.is_some()
        );
        if let Ok(plan) = plan {
            assert!(std::ptr::eq(plan.user(), grant.user));
            assert_eq!(plan.key, "a/b");
        }
    }

    #[kani::proof]
    fn get_object_byte_extent() {
        let size: u64 = kani::any();
        let first: u64 = kani::any();
        let last: Option<u64> = kani::any();
        let suffix: u64 = kani::any();
        let range = match kani::any::<u8>() {
            0 => Range::Full,
            1 => Range::From { first, last },
            _ => Range::Suffix(suffix),
        };
        let result = range.resolve(size);
        let satisfiable = match range {
            Range::Full => true,
            Range::From { first, last } => first < size && last.is_none_or(|n| n >= first),
            Range::Suffix(n) => size > 0 && n > 0,
        };
        assert_eq!(result.is_some(), satisfiable);
        if let Some(span) = result {
            assert!(span.start <= span.end && span.end <= size);
            match range {
                Range::Full => assert!(span.start == 0 && span.end == size),
                Range::From { first, last } => {
                    assert_eq!(span.start, first);
                    assert!(span.end > first);
                    assert_eq!(span.end - 1, last.unwrap_or(size - 1).min(size - 1));
                }
                Range::Suffix(n) => {
                    assert!(span.end == size && span.end - span.start == n.min(size))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_names_are_not_normalized() {
        for key in [
            "",
            "/",
            "./x",
            "a/../x",
            "a//b",
            "x/",
            ".reserved/raw/x",
            "a/.snapshot/x",
            "a\\b",
            "a:b",
            "a\0b",
        ] {
            assert!(!valid_key(key), "{key:?}");
        }
        assert!(valid_key("a/three words/é.csv"));
    }
}
