//! Products and their versions: "which vulnerabilities affect PHP 8.1.2?"
//!
//! NVD describes affected software as CPE matches, either an exact version
//! (cpe:2.3:a:php:php:8.1.2) or a wildcard with bounds
//! (versionStartIncluding 8.1.0, versionEndExcluding 8.1.14). We collect the
//! versions NVD mentions for a product and evaluate every match against them.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Version key: numeric segments compare numerically, the rest lexically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ver(Vec<Seg>);
#[derive(Clone, Debug, PartialEq, Eq)]
enum Seg {
    N(u64),
    S(String),
    /// OpenSSL letter release ("1.0.2a"): a fix release that sorts after its base.
    P(String),
}

impl Ver {
    pub fn parse(s: &str) -> Ver {
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut num: Option<bool> = None;
        let flush = |cur: &mut String, num: Option<bool>, out: &mut Vec<Seg>| {
            if !cur.is_empty() {
                out.push(match num {
                    Some(true) => Seg::N(cur.parse().unwrap_or(u64::MAX)),
                    _ => Seg::S(cur.to_lowercase()),
                });
                cur.clear();
            }
        };
        for ch in s.trim().trim_start_matches(['v', 'V']).chars() {
            if ch == '.' || ch == '-' || ch == '_' || ch == '+' || ch == ':' {
                flush(&mut cur, num, &mut out);
                num = None;
                continue;
            }
            let d = ch.is_ascii_digit();
            if num.is_some() && num != Some(d) {
                flush(&mut cur, num, &mut out);
            }
            num = Some(d);
            cur.push(ch);
        }
        flush(&mut cur, num, &mut out);
        Ver(out)
    }

    /// OpenSSL's 0.9.x-1.1.1 series number fix releases with letters after the
    /// patch number: 1.0.2 < 1.0.2a < ... < 1.0.2z < 1.0.2za. After trimming
    /// whitespace and leading 'v'/'V', a string of exactly three dot-separated
    /// ASCII-digit numbers followed by one or two lowercase ASCII letters has its
    /// letters read as a letter release. The major version is not checked.
    pub fn parse_openssl(s: &str) -> Ver {
        let mut v = Ver::parse(s);
        let t = s.trim().trim_start_matches(['v', 'V']);
        let letters = t
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_lowercase())
            .count();
        let num = &t[..t.len() - letters];
        let three_numbers = num.split('.').count() == 3
            && num
                .split('.')
                .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
        if (1..=2).contains(&letters) && three_numbers {
            if let Some(Seg::S(x)) = v.0.pop() {
                v.0.push(Seg::P(x));
            }
        }
        v
    }
}

impl Ord for Ver {
    fn cmp(&self, o: &Self) -> Ordering {
        for i in 0..self.0.len().max(o.0.len()) {
            let a = self.0.get(i);
            let b = o.0.get(i);
            let c = match (a, b) {
                (None, None) => Ordering::Equal,
                // 1.0 < 1.0.1 ; but 1.0 > 1.0-rc1 (pre-release tags sort before)
                (None, Some(Seg::S(_))) => Ordering::Greater,
                (Some(Seg::S(_)), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
                (Some(Seg::N(x)), Some(Seg::N(y))) => x.cmp(y),
                (Some(Seg::S(x)), Some(Seg::S(y))) => x.cmp(y),
                (Some(Seg::N(_)), Some(Seg::S(_))) => Ordering::Greater,
                (Some(Seg::S(_)), Some(Seg::N(_))) => Ordering::Less,
                (Some(Seg::P(x)), Some(Seg::P(y))) => x.cmp(y),
                (Some(Seg::P(_)), Some(Seg::N(_))) => Ordering::Less,
                (Some(Seg::N(_)), Some(Seg::P(_))) => Ordering::Greater,
                (Some(Seg::P(_)), Some(Seg::S(_))) => Ordering::Greater,
                (Some(Seg::S(_)), Some(Seg::P(_))) => Ordering::Less,
            };
            if c != Ordering::Equal {
                return c;
            }
        }
        Ordering::Equal
    }
}
impl PartialOrd for Ver {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

struct Match {
    vuln: usize,
    exact: Option<Ver>,
    start: Option<(Ver, bool)>,
    end: Option<(Ver, bool)>,
}

impl Match {
    fn hits(&self, v: &Ver) -> bool {
        if let Some(e) = &self.exact {
            return e == v;
        }
        if let Some((s, incl)) = &self.start {
            if v < s || (!incl && v == s) {
                return false;
            }
        }
        if let Some((e, incl)) = &self.end {
            if v > e || (!incl && v == e) {
                return false;
            }
        }
        true
    }
}

/// Real release numbers start with a digit and are not dates (2021-05-18).
fn plausible(v: &str) -> bool {
    let first_digit = v.trim_start_matches(['v', 'V']).chars().next().is_some_and(|c| c.is_ascii_digit());
    let date = v.len() == 10 && v.as_bytes()[4] == b'-' && v.as_bytes()[7] == b'-';
    first_digit && !date && v.len() <= 24
}

fn wild(v: &str) -> bool {
    v.is_empty() || v == "*" || v == "-"
}

#[derive(Serialize, Clone)]
pub struct VersionRow {
    pub version: String,
    pub total: usize,
    pub critical: usize,
    pub kev: usize,
    pub exploit: usize,
}

pub struct ProductIndex {
    pub vuln_ids: Vec<String>,
    matches: Vec<Match>,
    pub versions: Vec<(String, Ver)>,
    /// Version parser for this product (OpenSSL letter releases need their own).
    parse: fn(&str) -> Ver,
}

/// Load every CPE match for a product.
pub fn load(conn: &Connection, vendor: &str, product: &str) -> Result<ProductIndex> {
    let mut st = conn.prepare(
        "SELECT vuln_id, version, v_start, start_incl, v_end, end_incl FROM cpe_match
         WHERE vendor = ?1 AND product = ?2",
    )?;
    let parse: fn(&str) -> Ver = if vendor == "openssl" && product == "openssl" {
        Ver::parse_openssl
    } else {
        Ver::parse
    };
    let mut ids: Vec<String> = Vec::new();
    let mut pos: HashMap<String, usize> = HashMap::new();
    let mut matches = Vec::new();
    let mut seen_versions: HashSet<String> = HashSet::new();
    let mut rows = st.query(params![vendor, product])?;
    while let Some(r) = rows.next()? {
        let id: String = r.get(0)?;
        let version: String = r.get(1)?;
        let vs: String = r.get(2)?;
        let si: i64 = r.get(3)?;
        let ve: String = r.get(4)?;
        let ei: i64 = r.get(5)?;
        // "cpe:...:*:*" with no bounds means "some version, unspecified":
        // matching it against every version only produces noise.
        if wild(&version) && vs.is_empty() && ve.is_empty() {
            continue;
        }
        let idx = *pos.entry(id.clone()).or_insert_with(|| {
            ids.push(id.clone());
            ids.len() - 1
        });
        for v in [&version, &vs, &ve] {
            if !wild(v) && plausible(v) {
                seen_versions.insert(v.clone());
            }
        }
        matches.push(Match {
            vuln: idx,
            exact: if wild(&version) { None } else { Some(parse(&version)) },
            start: if vs.is_empty() { None } else { Some((parse(&vs), si != 0)) },
            end: if ve.is_empty() { None } else { Some((parse(&ve), ei != 0)) },
        });
    }
    let mut versions: Vec<(String, Ver)> = seen_versions.into_iter().map(|v| { let p = parse(&v); (v, p) }).collect();
    versions.sort_by(|a, b| b.1.cmp(&a.1));
    versions.dedup_by(|a, b| a.1 == b.1);
    Ok(ProductIndex { vuln_ids: ids, matches, versions, parse })
}

impl ProductIndex {
    pub fn affecting(&self, version: &str) -> Vec<String> {
        let v = (self.parse)(version);
        let mut hit = vec![false; self.vuln_ids.len()];
        for m in &self.matches {
            if !hit[m.vuln] && m.hits(&v) {
                hit[m.vuln] = true;
            }
        }
        hit.iter().enumerate().filter(|(_, h)| **h).map(|(i, _)| self.vuln_ids[i].clone()).collect()
    }

    /// Indices (into `self.versions`, newest first) hit by a match: a
    /// contiguous range since versions are sorted.
    fn span(&self, m: &Match) -> Option<(usize, usize)> {
        let vs = &self.versions;
        if let Some(e) = &m.exact {
            let i = vs.partition_point(|(_, v)| v > e);
            return (i < vs.len() && &vs[i].1 == e).then_some((i, i));
        }
        // newest first: first index whose version is <= end bound
        let lo = match &m.end {
            Some((e, true)) => vs.partition_point(|(_, v)| v > e),
            Some((e, false)) => vs.partition_point(|(_, v)| v >= e),
            None => 0,
        };
        let hi = match &m.start {
            Some((st, true)) => vs.partition_point(|(_, v)| v >= st),
            Some((st, false)) => vs.partition_point(|(_, v)| v > st),
            None => vs.len(),
        };
        (lo < hi).then(|| (lo, hi - 1))
    }

    /// Per-version counts for the newest `limit` versions.
    pub fn table(&self, conn: &Connection, limit: usize) -> Result<Vec<VersionRow>> {
        let n = self.versions.len().min(limit);
        let mut flags: Vec<(bool, bool, bool)> = vec![(false, false, false); self.vuln_ids.len()];
        let mut known = vec![false; self.vuln_ids.len()];
        {
            let mut st = conn.prepare_cached(
                "SELECT severity = 'CRITICAL', kev, n_edb + n_msf + n_nuclei + n_poc > 0 FROM vulns WHERE id = ?1",
            )?;
            for (i, id) in self.vuln_ids.iter().enumerate() {
                if let Ok(f) = st.query_row(params![id], |r| Ok((r.get::<_, bool>(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, bool>(2)?))) {
                    flags[i] = f;
                    known[i] = true;
                }
            }
        }
        // intervals per vuln, merged so a vuln counts once per version
        let mut per: Vec<Vec<(usize, usize)>> = vec![Vec::new(); self.vuln_ids.len()];
        for m in &self.matches {
            if let Some((a, b)) = self.span(m) {
                if a < n {
                    per[m.vuln].push((a, b.min(n - 1)));
                }
            }
        }
        let mut diff = vec![[0i64; 4]; n + 1];
        for (i, iv) in per.iter_mut().enumerate() {
            if iv.is_empty() || !known[i] {
                continue;
            }
            iv.sort_unstable();
            let mut merged: Vec<(usize, usize)> = Vec::new();
            for &(a, b) in iv.iter() {
                match merged.last_mut() {
                    Some(l) if a <= l.1 + 1 => l.1 = l.1.max(b),
                    _ => merged.push((a, b)),
                }
            }
            let (c, k, e) = flags[i];
            let add = [1, c as i64, k as i64, e as i64];
            for (a, b) in merged {
                for j in 0..4 {
                    diff[a][j] += add[j];
                    diff[b + 1][j] -= add[j];
                }
            }
        }
        let mut acc = [0i64; 4];
        let mut out = Vec::with_capacity(n);
        for (idx, (raw, _)) in self.versions.iter().take(n).enumerate() {
            for j in 0..4 {
                acc[j] += diff[idx][j];
            }
            out.push(VersionRow { version: raw.clone(), total: acc[0] as usize, critical: acc[1] as usize, kev: acc[2] as usize, exploit: acc[3] as usize });
        }
        Ok(out)
    }
}

/// Rebuild the products table (called at the end of a sync).
pub fn rebuild_products(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "BEGIN;
         DELETE FROM products;
         INSERT INTO products (vendor, product, part, n, kev, crit, latest)
           SELECT c.vendor, c.product, MIN(c.part), COUNT(DISTINCT c.vuln_id),
                  COUNT(DISTINCT CASE WHEN v.kev = 1 THEN v.id END),
                  COUNT(DISTINCT CASE WHEN v.severity = 'CRITICAL' THEN v.id END),
                  MAX(v.published)
           FROM cpe_match c JOIN vulns v ON v.id = c.vuln_id
           GROUP BY c.vendor, c.product;
         COMMIT;",
    )?;
    Ok(())
}

/// Group versions into branches ("8.1", "8.2", ...) for the UI.
pub fn branches(rows: &[VersionRow]) -> Vec<(String, Vec<VersionRow>)> {
    let mut map: BTreeMap<String, Vec<VersionRow>> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    for r in rows {
        let parts: Vec<&str> = r.version.split(['.', '-', '_']).collect();
        let b = if parts.len() >= 2 { format!("{}.{}", parts[0], parts[1]) } else { parts[0].to_string() };
        if !map.contains_key(&b) {
            order.push(b.clone());
        }
        map.entry(b).or_default().push(r.clone());
    }
    order.into_iter().map(|b| { let v = map.remove(&b).unwrap_or_default(); (b, v) }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn order() {
        assert!(Ver::parse("8.1.14") > Ver::parse("8.1.2"));
        assert!(Ver::parse("1.0") < Ver::parse("1.0.1"));
        assert!(Ver::parse("1.0-rc1") < Ver::parse("1.0"));
        assert!(Ver::parse("2.4.49") < Ver::parse("2.4.50"));
        assert!(Ver::parse("v1.10") > Ver::parse("1.9"));
    }
    #[test]
    fn ranges() {
        let m = Match { vuln: 0, exact: None, start: Some((Ver::parse("8.1.0"), true)), end: Some((Ver::parse("8.1.14"), false)) };
        assert!(m.hits(&Ver::parse("8.1.0")));
        assert!(m.hits(&Ver::parse("8.1.13")));
        assert!(!m.hits(&Ver::parse("8.1.14")));
        assert!(!m.hits(&Ver::parse("8.0.30")));
    }
}
#[cfg(test)]
mod openssl_letter_releases {
    use super::*;

    const CVE: &str = "CVE-TEST";
    /// OpenSSL's affected ranges for CVE-2023-0286, as published by OpenSSL (CNA)
    /// in the CVE record: https://github.com/CVEProject/cvelistV5/blob/main/cves/2023/0xxx/CVE-2023-0286.json
    const CVE_2023_0286: &[(&str, bool, &str, bool)] = &[
        ("1.0.2", true, "1.0.2zg", false),
        ("1.1.1", true, "1.1.1t", false),
        ("3.0.0", true, "3.0.8", false),
    ];

    /// Index one product whose cpe_match rows are wildcard versions with the given bounds.
    fn index(vendor: &str, product: &str, ranges: &[(&str, bool, &str, bool)]) -> ProductIndex {
        // HARNESS-BEGIN
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE cpe_match (vuln_id TEXT NOT NULL, part TEXT NOT NULL, vendor TEXT NOT NULL,
             product TEXT NOT NULL, version TEXT NOT NULL, v_start TEXT NOT NULL DEFAULT '',
             start_incl INTEGER NOT NULL DEFAULT 1, v_end TEXT NOT NULL DEFAULT '', end_incl INTEGER NOT NULL DEFAULT 0);",
        )
        .unwrap();
        for (s, si, e, ei) in ranges {
            conn.execute(
                "INSERT INTO cpe_match VALUES (?1, 'a', ?2, ?3, '*', ?4, ?5, ?6, ?7)",
                params![CVE, vendor, product, s, *si as i64, e, *ei as i64],
            )
            .unwrap();
        }
        load(&conn, vendor, product).unwrap()
        // HARNESS-END
    }

    fn affected(idx: &ProductIndex, v: &str) -> bool {
        idx.affecting(v).iter().any(|i| i == CVE)
    }

    #[test]
    fn letter_releases_sort_after_their_base() {
        // "hi is later than lo" <=> hi falls in the open range (lo, unbounded) and lo does not.
        for (lo, hi) in [
            ("1.0.2", "1.0.2a"),
            ("1.0.2a", "1.0.2b"),
            ("1.0.2y", "1.0.2z"),
            ("1.0.2z", "1.0.2za"),
            ("1.0.2za", "1.0.2zb"),
            ("1.1.1s", "1.1.1t"),
            ("1.0.2zg", "1.0.3"),
            ("1.1.1w", "3.0.0"),
        ] {
            // Checked from both sides: a start-exclusive and an end-inclusive range.
            let after = index("openssl", "openssl", &[(lo, false, "", false)]);
            assert!(
                affected(&after, hi) && !affected(&after, lo),
                "{lo} < {hi} (start-exclusive)"
            );
            let upto = index("openssl", "openssl", &[("", true, lo, true)]);
            assert!(
                affected(&upto, lo) && !affected(&upto, hi),
                "{lo} < {hi} (end-inclusive)"
            );
        }
    }

    #[test]
    fn cve_2023_0286_affects_published_releases_in_range() {
        let idx = index("openssl", "openssl", CVE_2023_0286);
        for v in [
            "1.0.2", "1.0.2a", "1.0.2k", "1.0.2u", "1.1.1", "1.1.1a", "1.1.1k", "1.1.1s", "3.0.0",
            "3.0.7",
        ] {
            assert!(affected(&idx, v), "{v} should be affected");
        }
    }

    #[test]
    fn cve_2023_0286_spares_fixed_and_unaffected_releases() {
        let idx = index("openssl", "openssl", CVE_2023_0286);
        for v in [
            "1.1.1t",
            "1.1.1u",
            "1.1.1w",
            "3.0.8",
            "3.0.22",
            "1.0.1u",
            "1.1.0l",
            "3.0.0-alpha1",
            "3.0.0-beta2",
        ] {
            assert!(!affected(&idx, v), "{v} should not be affected");
        }
    }

    #[test]
    fn letter_release_range_boundaries() {
        let excl = index("openssl", "openssl", &[("1.0.2a", false, "1.0.2f", false)]);
        assert!(
            !affected(&excl, "1.0.2a") && affected(&excl, "1.0.2b") && !affected(&excl, "1.0.2f")
        );
        let incl = index("openssl", "openssl", &[("1.1.1", true, "1.1.1t", true)]);
        assert!(affected(&incl, "1.1.1t") && !affected(&incl, "1.1.1u"));
        let z = index("openssl", "openssl", &[("1.0.2z", true, "1.0.2zb", false)]);
        assert!(
            !affected(&z, "1.0.2y")
                && affected(&z, "1.0.2z")
                && affected(&z, "1.0.2za")
                && !affected(&z, "1.0.2zb")
        );
    }

    #[test]
    fn other_products_keep_existing_ordering() {
        // Attached suffixes outside OpenSSL stay pre-releases, as before this change.
        let pre = index("example", "product", &[("", true, "1.0", false)]);
        assert!(affected(&pre, "1.0b") && affected(&pre, "1.0-rc1"));
        let three = index("example", "product", &[("2.4.1", true, "3.0", false)]);
        assert!(!affected(&three, "2.4.1a"));
        let shaped = index("example", "product", CVE_2023_0286);
        assert!(!affected(&shaped, "1.0.2u") && !affected(&shaped, "1.1.1k"));
    }

    #[test]
    fn letter_rule_is_limited_to_openssl_three_number_versions() {
        // Scope of this change: only the openssl:openssl product, and only X.Y.Z plus 1-2 letters.
        let other_product = index("openssl", "fips_object_module", CVE_2023_0286);
        assert!(
            !affected(&other_product, "1.0.2u"),
            "other OpenSSL-vendor products keep the generic order"
        );
        let two_numbers = index("openssl", "openssl", &[("", true, "1.0", false)]);
        assert!(
            affected(&two_numbers, "1.0b"),
            "1.0b is not a three-number letter release"
        );
    }
}

#[cfg(test)]
mod openssl_ordering_invariants {
    use super::*;
    use std::cmp::Ordering;

    /// Expected OpenSSL order, oldest first (pre-releases before their release, letters after their base).
    const ORDERED: [&str; 16] = [
        "1.0.1u",
        "1.0.2",
        "1.0.2a",
        "1.0.2b",
        "1.0.2y",
        "1.0.2z",
        "1.0.2za",
        "1.0.2zb",
        "1.0.2zg",
        "1.0.2.1",
        "1.0.3",
        "1.1.1",
        "1.1.1t",
        "3.0.0-alpha1",
        "3.0.0-beta2",
        "3.0.0",
    ];

    #[test]
    fn openssl_parser_orders_releases_and_stays_consistent() {
        let v: Vec<Ver> = ORDERED.iter().map(|s| Ver::parse_openssl(s)).collect();
        for i in 0..v.len() {
            for j in 0..v.len() {
                assert_eq!(
                    v[i].cmp(&v[j]),
                    i.cmp(&j),
                    "{} vs {}",
                    ORDERED[i],
                    ORDERED[j]
                );
                assert_eq!(
                    v[i].cmp(&v[j]) == Ordering::Equal,
                    v[i] == v[j],
                    "Ord/Eq agree: {} vs {}",
                    ORDERED[i],
                    ORDERED[j]
                );
            }
        }
    }
}
