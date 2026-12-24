use crate::model::{
    Application, Decision, Detector, DetectorKind, Domain, Effect, Expr, Input, MAX_DEPTH, MAX_DETECTORS, MAX_LARGE_UNIT_TEXT, MAX_LARGE_UNIT_VALUES,
    MAX_MATCHES, MAX_NODES, MAX_POLICY, MAX_RULES, MAX_TEXT, Masked, Mode, Output, Policy, Rule, Truth,
};
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization;

const FIELDS: &[&str] = &["channel", "provider", "tool", "device_id", "group_id", "model", "organization_id"];
const TEXT_FIELDS: &[&str] = &["prompt"];

fn bounded(value: &str, max: usize) -> bool { !value.is_empty() && value.len() <= max && !value.chars().any(char::is_control) }
fn identifier(value: &str) -> bool { value.len() <= 100 && !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')) }
fn regex(pattern: &str, ignore_case: bool) -> Result<Regex, String> {
    if pattern.len() > 1024 { return Err("Pattern exceeds the limit".into()); }
    let re = RegexBuilder::new(pattern).case_insensitive(ignore_case).size_limit(262144).dfa_size_limit(524288).build().map_err(|_| "Unsupported or excessive regular expression")?;
    if re.is_match("") { return Err("Patterns must not match empty input".into()); }
    Ok(re)
}
fn literal(value: &str, ignore_case: bool, whole_word: bool) -> Result<Regex, String> {
    if !bounded(value, 512) { return Err("Invalid literal".into()); }
    let escaped = regex::escape(value);
    regex(&if whole_word { format!(r"\b(?:{escaped})\b") } else { escaped }, ignore_case)
}
fn validate_expr(expr: &Expr, scope: bool, detectors: &BTreeSet<&str>, depth: usize, nodes: &mut usize) -> Result<(), String> {
    *nodes += 1;
    if depth > MAX_DEPTH || *nodes > MAX_NODES { return Err("Condition exceeds the complexity limit".into()); }
    match expr {
        Expr::All { children } | Expr::Any { children } | Expr::One { children } => {
            if !(2..=32).contains(&children.len()) { return Err("A condition group needs 2 to 32 children".into()); }
            for child in children { validate_expr(child, scope, detectors, depth + 1, nodes)?; }
        }
        Expr::Not { child } => validate_expr(child, scope, detectors, depth + 1, nodes)?,
        Expr::True => (),
        Expr::Upload if !scope => (),
        Expr::Contains { field, value, ignore_case, whole_word } if !scope && TEXT_FIELDS.contains(&field.as_str()) => { literal(value, *ignore_case, *whole_word)?; }
        Expr::Matches { field, detector, minimum } if !scope && TEXT_FIELDS.contains(&field.as_str()) && detectors.contains(detector.as_str()) && (1..=MAX_MATCHES).contains(minimum) => (),
        Expr::Eq { field, value } if FIELDS.contains(&field.as_str()) && bounded(value, 256) => (),
        Expr::In { field, values } if FIELDS.contains(&field.as_str()) && !values.is_empty() && values.len() <= 128 && values.iter().all(|v| bounded(v, 256)) => (),
        _ => return Err("Unsupported field, detector or condition".into()),
    }
    Ok(())
}

pub fn validate(policy: &Policy) -> Result<(), String> {
    if policy.schema_version != 1 || policy.rules.len() > MAX_RULES || policy.detectors.len() > MAX_DETECTORS || serde_json::to_vec(policy).map_err(|_| "Invalid policy")?.len() > MAX_POLICY { return Err("Unsupported or excessive policy".into()); }
    let mut detectors = BTreeSet::new();
    for d in &policy.detectors {
        if !identifier(&d.id) || !bounded(&d.name, 100) || !detectors.insert(d.id.as_str()) { return Err("Invalid or duplicate detector".into()); }
        validate_definition(&d.definition, &policy.detectors)?;
    }
    let mut ids = BTreeSet::new();
    for r in &policy.rules {
        if !identifier(&r.id) || !ids.insert(&r.id) || r.revision == 0 || r.revision > 9007199254740991 || !bounded(&r.name, 100) || r.message.len() > 1000 || r.message.contains('\0') { return Err("Invalid or duplicate rule".into()); }
        let multiple = validate_application(&r.application)?;
        let mut nodes = if multiple {2} else {0};
        validate_expr(&r.condition, false, &detectors, 0, &mut nodes)?;
        validate_expr(&r.scope, true, &detectors, usize::from(multiple), &mut nodes)?;
        validate_consequence(r, &policy.detectors)?;
    }
    Ok(())
}
fn is_dictionary(detectors: &[Detector], id: &str) -> bool {
    detectors.iter().any(|d| d.id == id && matches!(d.definition, DetectorKind::Dictionary { .. }))
}
fn validate_definition(definition: &DetectorKind, detectors: &[Detector]) -> Result<(), String> {
    match definition {
        DetectorKind::Literal { value, ignore_case, whole_word, .. } => { literal(value, *ignore_case, *whole_word)?; }
        DetectorKind::Regex { pattern, ignore_case } => { if pattern.len() > 200 { return Err("Custom pattern exceeds the limit".into()); } regex(pattern, *ignore_case)?; }
        DetectorKind::Builtin { category } => { builtin(category)?; }
        DetectorKind::Keyword { value, tier, exceptions } => {
            if !bounded(value, 200) || !["exact", "unicode", "fuzzy"].contains(&tier.as_str()) || exceptions.len() > 200 || exceptions.iter().any(|v| !bounded(v, 200)) { return Err("Invalid legacy keyword detector".into()); }
        }
        DetectorKind::Dictionary { values, exceptions } => {
            if values.len() > 200 || exceptions.len() > 200 || values.iter().chain(exceptions.iter()).any(|v| !bounded(v,200)) { return Err("Dictionary exceeds its limits".into()); }
        }
        DetectorKind::KeywordTier { dictionary, tier } => {
            if !["exact","unicode","fuzzy"].contains(&tier.as_str()) || !is_dictionary(detectors, dictionary) { return Err("Invalid dictionary reference".into()); }
        }
        DetectorKind::DictionaryContext { dictionary, minimum } => {
            if !(1..=200).contains(minimum) || !is_dictionary(detectors, dictionary) { return Err("Invalid contextual dictionary reference or threshold".into()); }
        }
    }
    Ok(())
}
/// Returns whether the rule names a list of targets, which costs condition nodes.
fn validate_application(application: &Option<Application>) -> Result<bool, String> {
    let targets: Vec<&str> = match application {
        Some(Application::Group{id}|Application::Device{id})=>vec![id.as_str()],
        Some(Application::Groups{ids}|Application::Devices{ids})=>ids.iter().map(String::as_str).collect(),
        _=>vec![],
    };
    let multiple=matches!(application,Some(Application::Groups{..}|Application::Devices{..}));
    if multiple && !(1..=128).contains(&targets.len()) {return Err("Choose 1 to 128 rule targets".into());}
    let mut identities=BTreeSet::new();
    for id in targets {
        if id.len()!=36 || !id.bytes().enumerate().all(|(i,b)|if [8,13,18,23].contains(&i){b==b'-'}else{b.is_ascii_hexdigit()}) || !identities.insert(id.to_ascii_lowercase()) {return Err("Invalid or duplicate rule application identity".into());}
    }
    Ok(multiple)
}
fn validate_consequence(r: &Rule, detectors: &[Detector]) -> Result<(), String> {
    if r.review && (matches!(r.consequence, Effect::Observe | Effect::Warn | Effect::Block)) { return Err("Review requires an interactive transformation".into()); }
    match &r.consequence {
        Effect::Observe | Effect::Block => (),
        Effect::Warn => {if r.message.trim().is_empty(){return Err("Confirmation requires a message".into());}},
        Effect::Replace { value, replacement, ignore_case, whole_word } => {
            literal(value, *ignore_case, *whole_word)?;
            if replacement.len() > 1024 || replacement.contains('\0') { return Err("Replacement exceeds the limit".into()); }
        }
        Effect::Mask { detector, label } => validate_mask(detectors.iter().find(|d| &d.id == detector), label)?,
    }
    Ok(())
}
fn validate_mask(target: Option<&Detector>, label: &str) -> Result<(), String> {
    let Some(target) = target.filter(|_| bounded(label, 60) && !label.contains(['[', ']'])) else { return Err("Invalid mask target or label".into()); };
    match &target.definition {
        DetectorKind::Regex { pattern, ignore_case } if regex(pattern, *ignore_case)?.is_match(label) => Err("A mask label must not match its own detector".into()),
        DetectorKind::Keyword{..}|DetectorKind::DictionaryContext{..} => Err("Contextual or approximate dictionary matches cannot mask; choose exact or Unicode matching".into()),
        DetectorKind::KeywordTier{tier,..} if tier=="fuzzy" => Err("Contextual or approximate dictionary matches cannot mask; choose exact or Unicode matching".into()),
        _ => Ok(()),
    }
}

fn builtin(category: &str) -> Result<Regex, String> {
    let pattern = match category {
        "email" => r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        "phone" => r"(?:\+[0-9]{1,3}[ .-]?)?(?:[0-9][ .-]?){8,14}[0-9]",
        "iban" => r"[A-Z]{2}[0-9]{2}(?:(?:[ ]{1,2}|\t|\r?\n|[.-])?[A-Z0-9]){11,30}",
        "card" => r"(?:[0-9]{13,19}|[0-9]{4}(?:[ .-][0-9]{4}){3}|[0-9]{4}[ .-][0-9]{6}[ .-][0-9]{5})",
        "social_id" | "fr_nir" => r"\b[12][0-9]{12,14}\b",
        "ca_sin" => r"\b[1-79][0-9]{2}(?:[ -]?[0-9]{3}){2}\b",
        "ch_avs" => r"\b756(?:[. ]?[0-9]{4}){2}[. ]?[0-9]{2}\b",
        "source_code" | "medical" => r"(?s).+",
        "ssn_us" | "us_ssn" => r"\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b",
        "ip" => r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b",
        _ => return Err("Unknown built-in detector".into()),
    };
    regex(pattern, true)
}

#[derive(Default)]
struct View { text: String, source: Vec<(usize, usize, usize)> }
fn view(text: &str, fold: bool, compact: bool) -> View {
    let mut out = View::default();
    for (at, c) in text.char_indices() {
        let end = at + c.len_utf8();
        let composed: String = c.to_string().nfkc().collect();
        let chars: Vec<char> = if fold { unicode_security::skeleton(&composed).flat_map(char::to_lowercase).collect() } else { composed.chars().collect() };
        for c in chars {
            if invisible(c) || unicode_normalization::char::is_combining_mark(c) || (compact && !c.is_alphanumeric()) { continue; }
            out.source.push((out.text.len(), at, end)); out.text.push(c);
        }
    }
    out
}
fn invisible(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{8e2}' | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{890}' | '\u{891}' | '\u{fff0}'..='\u{fff8}' | '\u{13430}'..='\u{1343f}' | '\u{e0000}'..='\u{e0fff}')
}
impl View {
    fn range(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        let first = self.source.partition_point(|s| s.0 < start); let last = self.source.partition_point(|s| s.0 < end);
        (first < last).then(|| (self.source[first].1, self.source[last - 1].2))
    }
}
// Legacy exclusions removed an entire normalized entry, never just a context.
// Compact mutable policies to a positive list without changing that behavior.
pub fn normalize_dictionaries(policy: &mut Policy) -> Result<(), String> {
    validate(policy)?;
    for detector in &mut policy.detectors {
        if let DetectorKind::Dictionary { values, exceptions } = &mut detector.definition {
            if exceptions.is_empty() { continue; }
            let excluded: BTreeSet<String> = exceptions.iter().map(|value| view(value,true,false).text).collect();
            values.retain(|value| !excluded.contains(&view(value,true,false).text));
            exceptions.clear();
        }
    }
    Ok(())
}

fn distance_one(a: &str, b: &str) -> bool {
    let a: Vec<char> = a.chars().collect(); let b: Vec<char> = b.chars().collect();
    if a.len() < 4 || a.len() > 64 || b.len() > 64 || a.len().abs_diff(b.len()) > 1 { return false; }
    let (mut i, mut j, mut errors) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        if a[i] == b[j] { i += 1; j += 1; continue; }
        errors += 1; if errors > 1 { return false; }
        if a.len() >= b.len() { i += 1; }
        if b.len() >= a.len() { j += 1; }
    }
    errors + a.len() - i + b.len() - j <= 1
}
fn digits(compact: &str) -> Vec<u32> { compact.chars().filter_map(|c| c.to_digit(10)).collect() }
fn luhn(digits: &[u32]) -> bool {
    digits.iter().rev().enumerate().map(|(i,v)| { let n = if i % 2 == 1 { v * 2 } else { *v }; if n > 9 { n - 9 } else { n } }).sum::<u32>() % 10 == 0
}
fn iban(compact: &str) -> bool {
    let value = compact.to_ascii_uppercase(); if !(15..=34).contains(&value.len()) || !value.is_ascii() { return false; }
    let mut remainder = 0; for b in value.bytes().skip(4).chain(value.bytes().take(4)) {
        if b.is_ascii_digit() { remainder = (remainder * 10 + u32::from(b - b'0')) % 97; }
        else if b.is_ascii_uppercase() { remainder = (remainder * 100 + u32::from(b - b'A' + 10)) % 97; } else { return false; }
    } remainder == 1
}
fn plausible(category: &str, text: &str) -> bool {
    let compact: String = text.chars().filter(|c| !matches!(c, ' ' | '-' | '.' | '\t' | '\n' | '\r')).collect();
    match category {
        "ip" => text.parse::<std::net::Ipv4Addr>().is_ok(),
        "ssn_us" | "us_ssn" => { let p: Vec<_> = text.split('-').collect(); p.len() == 3 && p[0] != "000" && p[0] != "666" && !p[0].starts_with('9') && p[1] != "00" && p[2] != "0000" }
        "source_code" => {
            let indicators=["function ","import ","fn ","def ","class ","return ","const ","public ","#include","=>","->","()","{}","};"];
            let hits=indicators.iter().filter(|term|text.contains(**term)).count();
            let nested=text.chars().scan(0i32,|depth,c|{*depth+=match c{'{'|'('| '['=>1,'}'|')'|']'=>-1,_=>0};Some(*depth)}).any(|depth|depth>=2);
            hits>=3||(hits>=2&&nested)
        }
        "medical" => {let lower=text.to_lowercase();["diagnostic","ordonnance","prescription","medical record","dossier médical"].iter().filter(|term|lower.contains(**term)).take(2).count()>=2}
        "ch_avs" => {
            let d=digits(&compact);
            d.len()==13&&compact.starts_with("756")&&d.iter().enumerate().map(|(i,v)|if i%2==1{v*3}else{*v}).sum::<u32>()%10==0
        }
        "ca_sin" => { let d=digits(&compact); d.len()==9&&d[0]!=0&&d[0]!=8&&luhn(&d) }
        "card" => { let d = digits(&compact); (13..=19).contains(&d.len()) && !d.iter().all(|v| *v == d[0]) && luhn(&d) }
        "iban" => iban(&compact),
        _ => true,
    }
}

fn ranges(detector: &Detector, text: &str) -> Result<Vec<(usize, usize)>, String> {
    let (re, normalize) = match &detector.definition {
        DetectorKind::Literal { value, ignore_case, whole_word, unicode } => (literal(value, *ignore_case, *whole_word)?, *unicode),
        DetectorKind::Regex { pattern, ignore_case } => (regex(pattern, *ignore_case)?, true),
        DetectorKind::Builtin { category } => return builtin_ranges(category, text),
        DetectorKind::Keyword { value, tier, exceptions } => return Ok(keyword_ranges(value, tier, exceptions, text)),
        DetectorKind::Dictionary { .. } | DetectorKind::KeywordTier { .. } | DetectorKind::DictionaryContext { .. } => return Err("Dictionary requires policy context".into()),
    };
    if !normalize { return Ok(re.find_iter(text).take(MAX_MATCHES + 1).map(|m| (m.start(), m.end())).collect()); }
    let normalized = view(text, false, false);
    Ok(re.find_iter(&normalized.text).take(MAX_MATCHES + 1).filter_map(|m| normalized.range(m.start(), m.end())).collect())
}

fn keyword_ranges(value: &str, tier: &str, exceptions: &[String], text: &str) -> Vec<(usize, usize)> {
    let key = view(value, true, false).text;
    if exceptions.iter().any(|e| view(e, true, false).text == key) { return vec![]; }
    let lower=text.to_lowercase();let keyword=value.to_lowercase();
    if tier == "exact" {
        return lower.match_indices(&keyword).take(MAX_MATCHES+1).map(|(at,_)|{
            if text.get(at..at+keyword.len()).is_some_and(|value|value.to_lowercase()==keyword){(at,at+keyword.len())}else{(0,text.len())}
        }).collect();
    }
    if lower.contains(&keyword) { return vec![]; }
    let folded = view(text, true, false); let compact = view(text, true, true); let short = view(value, true, true).text;
    let mapped = if folded.text.contains(&key) { Some((&folded, key.as_str())) } else if short.chars().count() >= 4 && compact.text.contains(&short) { Some((&compact, short.as_str())) } else { None };
    if tier == "unicode" {
        return mapped.map_or(vec![], |(v, k)| v.text.match_indices(k).filter_map(|(at, _)| v.range(at, at + k.len())).take(MAX_MATCHES + 1).collect());
    }
    if mapped.is_none() && folded.text.split(|c: char| !c.is_alphanumeric()).any(|word| distance_one(&key, word)) { vec![(0, text.len())] } else { vec![] }
}

// Built-in candidates can greedily absorb following words; retry bounded prefixes.
fn builtin_ranges(category: &str, text: &str) -> Result<Vec<(usize, usize)>, String> {
    if matches!(category,"source_code"|"medical") { return Ok(if plausible(category,text){vec![(0,text.len())]}else{vec![]}); }
    let normalized = view(text, false, false); let source = normalized.text.as_str();
    let re = builtin(category)?;
    let whole = regex(&format!("^(?:{})$", re.as_str()), true)?;
    let mut output = Vec::new(); let mut at = 0;
    while at < source.len() {
        let Some(m) = re.find_at(source, at) else { break; };
        let mut ends: Vec<usize> = std::iter::once(m.end()).chain(source[m.start()..m.end()].char_indices().filter(|(i,c)| *i > 0 && !c.is_alphanumeric()).map(|(i,_)| m.start()+i).filter(|end| source[..*end].chars().next_back().is_some_and(char::is_alphanumeric))).collect();
        ends[1..].reverse();
        let candidate = ends.into_iter().find(|end| {
            let boundary = !matches!(category, "card" | "iban") || (!source[..m.start()].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric()) && !source[*end..].chars().next().is_some_and(|c| c.is_ascii_alphanumeric()));
            boundary && whole.is_match(&source[m.start()..*end]) && plausible(category, &source[m.start()..*end])
        });
        if let Some(end) = candidate { if let Some(range) = normalized.range(m.start(), end) { output.push(range); } at = end; }
        else { at = m.start() + source[m.start()..].chars().next().map_or(1, char::len_utf8); }
        if output.len() > MAX_MATCHES { break; }
    }
    Ok(output)
}

#[derive(Clone)]
struct Marker { field: String, index: usize, start: usize, end: usize, detector: String }
#[derive(Clone, Copy)]
struct WorkBudget {
    bytes: usize,
    #[cfg(not(target_arch="wasm32"))]
    deadline: std::time::Instant,
}
impl WorkBudget {
    fn new() -> Self { Self { bytes:64*1024*1024,
        #[cfg(not(target_arch="wasm32"))]
        deadline:std::time::Instant::now()+std::time::Duration::from_secs(2),
    } }
    fn charge(&mut self,bytes:usize)->Result<(),String> {
        #[cfg(not(target_arch="wasm32"))]
        if std::time::Instant::now()>=self.deadline{return Err("Inspection work deadline exceeded".into());}
        self.bytes=self.bytes.checked_sub(bytes.max(4096)).ok_or("Inspection work budget exceeded")?;
        Ok(())
    }
}
struct Env<'a> { input: &'a Input, markers: &'a [Marker], budget: usize, work: Option<WorkBudget>, context_work: WorkBudget }
fn dictionary<'a>(policy: &'a Policy, id: &str) -> Result<(&'a [String], &'a [String]), String> {
    match policy.detectors.iter().find(|d| d.id == id) {
        Some(Detector { definition:DetectorKind::Dictionary { values,exceptions }, .. }) => Ok((values,exceptions)),
        _ => Err("Dictionary unavailable".into()),
    }
}
impl Env<'_> {
    fn charge(&mut self, bytes: usize) -> Result<(), String> { self.work.as_mut().map_or(Ok(()), |work| work.charge(bytes)) }
    // Count distinct expressions within this one text value, never
    // repetitions or expressions spread across independent values.
    fn context_ranges(&mut self, values: &[String], exceptions: &[String], minimum: usize, text: &str) -> Result<Vec<(usize,usize)>, String> {
        let lower=text.to_lowercase();
        let excluded:BTreeSet<_>=exceptions.iter().map(|v|view(v,true,false).text).collect();
        let terms:BTreeSet<_>=values.iter().filter(|v|!excluded.contains(&view(v,true,false).text)).map(|v|v.to_lowercase()).collect();
        let mut hits=0;
        for term in terms {
            self.context_work.charge(lower.len())?;
            self.charge(lower.len())?;
            if lower.contains(&term) { hits+=1; if hits>=minimum {break;} }
        }
        Ok(if hits>=minimum {vec![(0,text.len())]} else {vec![]})
    }
    fn dictionary_ranges(&mut self, values: &[String], exceptions: &[String], tier: &str, text: &str) -> Result<Vec<(usize,usize)>, String> {
        let mut found=Vec::new();
        for value in values {
            self.charge(text.len())?;
            found.extend(keyword_ranges(value,tier,exceptions,text)); if found.len()>MAX_MATCHES{return Err("Detection budget exceeded".into());}
        }
        Ok(found)
    }
    fn detect(&mut self, detector: &Detector, text: &str) -> Result<Vec<(usize,usize)>, String> {
        let policy = &self.input.policy;
        match &detector.definition {
            DetectorKind::DictionaryContext { dictionary:id,minimum } => { let (values,exceptions)=dictionary(policy,id)?; self.context_ranges(values,exceptions,*minimum,text) }
            DetectorKind::KeywordTier { dictionary:id,tier } => { let (values,exceptions)=dictionary(policy,id)?; self.dictionary_ranges(values,exceptions,tier,text) }
            DetectorKind::Dictionary { values,exceptions } => self.dictionary_ranges(values,exceptions,"exact",text),
            _ => { self.charge(text.len())?; ranges(detector,text) }
        }
    }
    fn matches(&mut self, field: &str, detector: &Detector) -> Result<Option<Vec<(usize,usize,usize)>>, String> {
        let Some(texts) = self.input.texts.get(field) else { return Ok(None); };
        let mut found = Vec::new();
        for (index, text) in texts.iter().enumerate() {
            let detected = self.detect(detector,text)?;
            for (start,end) in detected {
                if self.budget == 0 { return Err("Detection budget exceeded".into()); } self.budget -= 1;
                if self.markers.iter().any(|m| m.field == field && m.index == index && m.detector == detector.id && start >= m.start && end <= m.end) { continue; }
                found.push((index,start,end));
            }
        }
        Ok(Some(found))
    }
    fn expr(&mut self, value: &Expr) -> Result<Truth, String> {
        use Truth::*;
        Ok(match value {
            Expr::True => True,
            Expr::Upload => match self.input.upload { Some(true) => True, Some(false) => False, None => Unknown },
            Expr::Not { child } => match self.expr(child)? { True => False, False => True, Unknown => Unknown },
            Expr::All { children } | Expr::Any { children } | Expr::One { children } => {
                let values: Vec<Truth> = children.iter().map(|v| self.expr(v)).collect::<Result<_,_>>()?;
                group_truth(value, &values)
            }
            Expr::Eq { field, value } => self.input.facts.get(field).map_or(Unknown, |actual| if actual == value { True } else { False }),
            Expr::In { field, values } => self.input.facts.get(field).map_or(Unknown, |actual| if values.contains(actual) { True } else { False }),
            Expr::Contains { field, value, ignore_case, whole_word } => {
                let d = Detector { id: "literal".into(), name: "literal".into(), definition: DetectorKind::Literal { value:value.clone(), ignore_case:*ignore_case, whole_word:*whole_word, unicode:false } };
                match self.matches(field, &d)? { None => Unknown, Some(v) if v.is_empty() => False, _ => True }
            }
            Expr::Matches { field, detector, minimum } => {
                let d = self.input.policy.detectors.iter().find(|d| &d.id == detector).ok_or("Detector is unavailable")?.clone();
                match self.matches(field, &d)? { None => Unknown, Some(v) if v.len() >= *minimum => True, _ => False }
            }
        })
    }
}

fn group_truth(group: &Expr, values: &[Truth]) -> Truth {
    let yes = values.iter().filter(|v| **v == Truth::True).count(); let unknown = values.contains(&Truth::Unknown);
    match group {
        Expr::All { .. } => if values.contains(&Truth::False) { Truth::False } else if unknown { Truth::Unknown } else { Truth::True },
        Expr::Any { .. } => if yes > 0 { Truth::True } else if unknown { Truth::Unknown } else { Truth::False },
        _ => if yes > 1 { Truth::False } else if unknown { Truth::Unknown } else if yes == 1 { Truth::True } else { Truth::False },
    }
}

#[derive(Clone)]
struct Patch { field: String, index: usize, start: usize, end: usize, replacement: String, label: String, sources: Vec<(usize,String)>, mask: bool, priority: u16, id: String }
fn effect_name(effect: &Effect) -> &'static str { match effect { Effect::Observe => "observe", Effect::Warn => "warn", Effect::Block => "block", Effect::Mask { .. } => "mask", Effect::Replace { .. } => "replace" } }
fn patches(env: &mut Env<'_>, rule: &Rule, decision: usize) -> Result<Vec<Patch>,String> {
    let (detector, label, replacement, mask) = match &rule.consequence {
        Effect::Mask { detector, label } => (env.input.policy.detectors.iter().find(|d| &d.id == detector).ok_or("Detector is unavailable")?.clone(), label.as_str(), "", true),
        Effect::Replace { value, replacement, ignore_case, whole_word } => (Detector { id: format!("replace-{}",rule.id), name: "replacement".into(), definition: DetectorKind::Literal { value:value.clone(), ignore_case:*ignore_case, whole_word:*whole_word, unicode:false } }, "", replacement.as_str(), false),
        _ => return Ok(vec![]),
    };
    let mut found = Vec::new(); let mut numbers: BTreeMap<String,usize> = BTreeMap::new();
    for field in TEXT_FIELDS {
        if let Some(matches) = env.matches(field, &detector)? {
            for (index,start,end) in matches { found.push((field.to_string(),index,start,end)); }
        }
    }
    if mask { for (field,index,start,end) in &found { let value = &env.input.texts[field][*index][*start..*end]; if !numbers.contains_key(value) { numbers.insert(value.to_string(),numbers.len()+1); } } }
    Ok(found.into_iter().map(|(field,index,start,end)| {
        let value = &env.input.texts[&field][index][start..end];
        let replacement = if mask { if numbers.len() > 1 { format!("[{label}{}]", numbers[value]) } else { format!("[{label}]") } } else { replacement.to_string() };
        Patch { field,index,start,end,replacement,label:label.to_string(),sources:vec![(decision,detector.id.clone())],mask,priority:rule.priority,id:rule.id.clone() }
    }).collect())
}

fn application_truth(application:&Option<Application>,facts:&BTreeMap<String,String>)->Truth {
    let (field,ids):(&str,Vec<&str>)=match application {
        None|Some(Application::Organization)=>return Truth::True,
        Some(Application::Group{id})=>("group_id",vec![id.as_str()]),
        Some(Application::Device{id})=>("device_id",vec![id.as_str()]),
        Some(Application::Groups{ids})=>("group_id",ids.iter().map(String::as_str).collect()),
        Some(Application::Devices{ids})=>("device_id",ids.iter().map(String::as_str).collect()),
    };
    facts.get(field).map_or(Truth::Unknown,|actual|if ids.iter().any(|id|actual.eq_ignore_ascii_case(id)){Truth::True}else{Truth::False})
}

pub fn evaluate(input: &Input) -> Result<Output, String> {
    evaluate_bounded(input,MAX_TEXT,256,Some(WorkBudget::new()),false)
}

/// Inspect one complete larger structured unit, never independent fragments.
/// This entry point is deliberately absent from dispatch: JSON/WASM callers
/// cannot select a different capacity through facts or request fields.
pub fn evaluate_large_unit(input:&Input)->Result<Output,String> {
    evaluate_bounded(input,MAX_LARGE_UNIT_TEXT,MAX_LARGE_UNIT_VALUES,Some(WorkBudget::new()),false)
}

/// A qualified native adapter may request the same interactive consequences as
/// a browser for one complete unit. This entry point is absent from dispatch;
/// its output is a decision description, never approval or a send capability.
pub fn evaluate_native_review_unit(input:&Input)->Result<Output,String>{
    if input.policy.domain!=Domain::Endpoint||!input.policy.inspection||!input.policy.native_inspection
        ||input.facts.get("channel").map(String::as_str)!=Some("native"){
        return Err("Native review requires an enabled native inspection context".into());
    }
    evaluate_bounded(input,MAX_LARGE_UNIT_TEXT,MAX_LARGE_UNIT_VALUES,Some(WorkBudget::new()),true)
}

fn validate_input(input:&Input,max_text:usize,max_values:usize)->Result<(),String> {
    if input.texts.len() > 2 || input.texts.keys().any(|k| !TEXT_FIELDS.contains(&k.as_str())) || input.texts.values().map(Vec::len).sum::<usize>() > max_values || input.texts.values().flatten().map(String::len).sum::<usize>() > max_text || input.facts.len() > FIELDS.len() || input.facts.iter().any(|(k,v)| !FIELDS.contains(&k.as_str()) || !bounded(v,256)) { return Err("Inspection input exceeds its limits or has unknown fields".into()); }
    Ok(())
}
fn both(left:&Truth,right:&Truth)->Truth {
    if *left==Truth::False||*right==Truth::False{Truth::False}else if *left==Truth::Unknown||*right==Truth::Unknown{Truth::Unknown}else{Truth::True}
}
fn rule_decision(rule:&Rule,condition:Truth,scope:Truth,outcome:&str)->Decision {
    Decision { rule_id:rule.id.clone(), rule_revision:rule.revision, rule_name:rule.name.clone(), mode:rule.mode.clone(), consequence:effect_name(&rule.consequence).into(), condition, scope, outcome:outcome.into(), occurrences:0 }
}
/// What the matching rules ask for, before any transformation is applied.
#[derive(Default)]
struct Prepared { changes: Vec<Patch>, review: bool, notices: Vec<String> }
impl Prepared {
    fn notice(&mut self,message:&str) { if !self.notices.iter().any(|known|known==message){self.notices.push(message.into());} }
}
fn prepare_rule(env:&mut Env<'_>,rule:&Rule,confirmation_available:bool,prepared:&mut Prepared,output:&mut Output)->Result<(),String> {
    if rule.mode == Mode::Disabled { return Ok(()); }
    let scope = both(&env.expr(&rule.scope)?,&application_truth(&rule.application,&env.input.facts));
    if scope == Truth::False { return Ok(()); }
    let condition = env.expr(&rule.condition)?;
    if condition == Truth::False { return Ok(()); }
    let unknown = scope == Truth::Unknown || condition == Truth::Unknown;
    let active = rule.mode == Mode::Active;
    let warn = matches!(rule.consequence,Effect::Warn);
    let unavailable=unknown || warn && !confirmation_available;
    let outcome = if unknown { "unavailable" } else if !active { "simulated" } else { "matched" };
    let index = output.decisions.len();
    output.decisions.push(rule_decision(rule,condition,scope,outcome));
    if active && ((unavailable && !matches!(rule.consequence,Effect::Observe)) || matches!(rule.consequence, Effect::Block)) {
        output.action = "block".into(); output.reason = if unavailable { "control_unavailable".into() } else { rule.message.clone() }; output.decisions[index].outcome = if unavailable { "unavailable" } else { "blocked" }.into();
        return Ok(());
    }
    if unknown { return Ok(()); }
    if active && warn {output.confirmation=true;prepared.review=true;prepared.notice(&rule.message);output.decisions[index].outcome="prepared".into();}
    let changes = patches(env,rule,index)?; output.decisions[index].occurrences = changes.len();
    if active { prepared.review |= rule.review && !changes.is_empty(); prepared.changes.extend(changes); }
    Ok(())
}
fn resolve_overlaps(mut all:Vec<Patch>)->Vec<Patch> {
    all.sort_by(|a,b| (!a.mask,a.priority,&a.id,&a.field,a.index,a.start).cmp(&(!b.mask,b.priority,&b.id,&b.field,b.index,b.start)));
    let mut chosen: Vec<Patch> = Vec::new();
    for mut change in all {
        let overlaps: Vec<usize> = chosen.iter().enumerate().filter(|(_,p)| p.field == change.field && p.index == change.index && p.start < change.end && change.start < p.end).map(|(i,_)| i).collect();
        if overlaps.is_empty() { chosen.push(change); }
        else if change.mask {
            // A mask must cover the union: discarding an overlap could expose its tail.
            for index in overlaps.into_iter().rev() {
                let old = chosen.remove(index);
                change.start = change.start.min(old.start); change.end = change.end.max(old.end);
                change.sources.extend(old.sources);
                if (old.priority,&old.id) < (change.priority,&change.id) {
                    change.replacement=old.replacement;change.label=old.label;change.priority=old.priority;change.id=old.id;
                }
            }
            chosen.push(change);
        }
    }
    chosen.sort_by(|a,b| (&a.field,a.index,a.start).cmp(&(&b.field,b.index,b.start)));
    chosen
}
/// Writes the transformed texts and returns where each mask landed in them.
fn apply_patches(input:&Input,chosen:&[Patch],max_text:usize,output:&mut Output)->Result<Vec<Marker>,String> {
    let mut markers = Vec::new();
    for (field,texts) in &input.texts {
        for (index,text) in texts.iter().enumerate() {
            let mut result = String::new(); let mut cursor = 0;
            for patch in chosen.iter().filter(|p| p.field == *field && p.index == index) {
                result.push_str(&text[cursor..patch.start]); let start = result.len(); result.push_str(&patch.replacement); cursor = patch.end;
                if patch.mask { output.masked.push(Masked { field:field.clone(),index,start,end:result.len(),source_start:patch.start,source_end:patch.end,label:patch.label.clone() }); }
                for (decision,detector) in &patch.sources {
                    output.decisions[*decision].outcome = "prepared".into();
                    if patch.mask { markers.push(Marker { field:field.clone(),index,start,end:result.len(),detector:detector.clone() }); }
                }
                if result.len() > max_text { return Err("Transformed content exceeds the limit".into()); }
            }
            result.push_str(&text[cursor..]); output.texts.get_mut(field).ok_or("Output field unavailable")?[index] = result;
        }
    }
    output.transformed = output.texts != input.texts;
    if output.texts.values().flatten().map(String::len).sum::<usize>() > max_text { return Err("Transformed content exceeds the limit".into()); }
    Ok(markers)
}
fn block_original(output:&mut Output,original:&Input,reason:&str) {
    output.action="block".into();output.reason=reason.into();output.masked.clear();output.texts=original.texts.clone();output.transformed=false;output.confirmation=false;
}
/// Checks one active rule against the transformed text. Returns true when the
/// transformation is refused and the output already blocks the original text.
fn recheck_rule(env:&mut Env<'_>,rule:&Rule,original:&Input,confirmation_available:bool,prepared:&mut Prepared,output:&mut Output)->Result<bool,String> {
    if rule.mode != Mode::Active {return Ok(false);}
    let scope=both(&application_truth(&rule.application,&original.facts),&env.expr(&rule.scope)?);
    let condition=env.expr(&rule.condition)?;
    if scope==Truth::False||condition==Truth::False{return Ok(false);}
    if matches!(rule.consequence,Effect::Warn) {
        if scope==Truth::Unknown||condition==Truth::Unknown{
            block_original(output,original,"control_unavailable");
            output.decisions.push(rule_decision(rule,condition,scope,"unavailable"));
            return Ok(true);
        }
        if !confirmation_available{return Err("Confirmation is unavailable in this context".into());}
        output.confirmation=true;
        prepared.notice(&rule.message);
        if !output.decisions.iter().any(|d|d.rule_id==rule.id){output.decisions.push(rule_decision(rule,Truth::True,Truth::True,"prepared"));}
    }
    if !matches!(rule.consequence,Effect::Block) && patches(env,rule,0)?.is_empty() {return Ok(false);}
    block_original(output,original,"transformation_unsatisfied");
    if let Some(d) = output.decisions.iter_mut().find(|d| d.rule_id == rule.id) { d.outcome = "final_blocked".into(); }
    else { output.decisions.push(rule_decision(rule,Truth::True,Truth::True,"final_blocked")); }
    Ok(true)
}
/// Asks for the pending confirmation and names the decisions which changed nothing.
fn settle(notices:&[String],output:&mut Output)->Result<(),String> {
    if output.confirmation {output.action="review".into();output.reason=notices.join("\n\n");if output.reason.len()>MAX_TEXT{return Err("Confirmation messages exceed the limit".into());}}
    for decision in output.decisions.iter_mut().filter(|d| d.outcome == "matched") { decision.outcome = if decision.consequence == "observe" { "observed" } else { "overridden" }.into(); }
    Ok(())
}

fn evaluate_bounded(input:&Input,max_text:usize,max_values:usize,work:Option<WorkBudget>,native_review:bool)->Result<Output,String> {
    validate(&input.policy)?;
    validate_input(input,max_text,max_values)?;
    let mut output = Output { masked: vec![], action: "observe".into(), texts: input.texts.clone(), decisions: vec![], reason: String::new(), transformed: false, confirmation:false };
    let confirmation_available=input.facts.get("channel").is_some_and(|channel|channel=="browser"||native_review&&channel=="native");
    if !input.policy.inspection || (input.policy.domain == Domain::Endpoint && input.facts.get("channel").is_some_and(|value| value == "native") && !input.policy.native_inspection) { return Ok(output); }
    let mut env = Env { input, markers: &[], budget:8192, work, context_work:WorkBudget::new() };
    let mut prepared = Prepared::default();
    let mut ordered: Vec<&Rule> = input.policy.rules.iter().collect(); ordered.sort_by(|a,b| (a.priority,&a.id).cmp(&(b.priority,&b.id)));
    for rule in &ordered { prepare_rule(&mut env,rule,confirmation_available,&mut prepared,&mut output)?; }
    if output.action == "block" {
        output.confirmation=false;
        for d in output.decisions.iter_mut().filter(|d| d.outcome == "matched" || d.consequence=="warn"&&d.outcome=="prepared") { d.outcome = "overridden".into(); }
        return Ok(output);
    }
    let chosen = resolve_overlaps(std::mem::take(&mut prepared.changes));
    let markers = apply_patches(input,&chosen,max_text,&mut output)?;
    if output.transformed {
        let final_input = Input { policy:input.policy.clone(),texts:output.texts.clone(),facts:input.facts.clone(),upload:input.upload };
        let mut final_env = Env { input:&final_input,markers:&markers,budget:8192,work:env.work,context_work:env.context_work };
        for rule in &ordered {
            if recheck_rule(&mut final_env,rule,input,confirmation_available,&mut prepared,&mut output)? { return Ok(output); }
        }
        output.action = if prepared.review { "review" } else { "transform" }.into();
    }
    settle(&prepared.notices,&mut output)?;
    Ok(output)
}


/// Requirements inferred from partial facts, never a transmission permission.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct TransmissionRequirements{pub inspection:bool,pub control:bool}

/// Query requirements without accepting or inspecting text. Unknown facts remain
/// conservative, using the ordinary condition, scope and application semantics.
/// Validation runs once for the complete batch.
pub fn requirements_for_facts(policy:&Policy,queries:&[BTreeMap<String,String>])->Result<Vec<TransmissionRequirements>,String>{
    validate(policy)?;
    if queries.len()>128 || queries.iter().any(|facts|facts.len()>FIELDS.len()
        || facts.iter().any(|(key,value)|!FIELDS.contains(&key.as_str())||!bounded(value,256))){
        return Err("Control query exceeds its limits or has unknown fields".into());
    }
    let mut input=Input{policy:policy.clone(),texts:BTreeMap::new(),facts:BTreeMap::new(),upload:None};
    let mut required=Vec::with_capacity(queries.len());
    for facts in queries {
        input.facts=facts.clone();
        let mut need=TransmissionRequirements{inspection:false,control:false};
        if !policy.inspection || input.facts.get("channel").is_some_and(|value|value=="native")&&!policy.native_inspection {
            required.push(need);continue;
        }
        let mut env=Env{input:&input,markers:&[],budget:8192,work:Some(WorkBudget::new()),context_work:WorkBudget::new()};
        for rule in &policy.rules {
            if rule.mode==Mode::Disabled {continue;}
            if env.expr(&rule.scope)?==Truth::False || application_truth(&rule.application,&input.facts)==Truth::False {continue;}
            if env.expr(&rule.condition)?==Truth::False {continue;}
            need.inspection=true;
            need.control|=rule.mode==Mode::Active&&(!matches!(rule.consequence,Effect::Observe)||rule.review);
            if need.control {break;}
        }
        required.push(need);
    }
    Ok(required)
}

pub fn control_requirements(policy:&Policy,queries:&[BTreeMap<String,String>])->Result<Vec<bool>,String>{
    Ok(requirements_for_facts(policy,queries)?.into_iter().map(|need|need.control).collect())
}

pub(crate) fn scope_allows_channel(policy:&Policy,scope:&Expr,channel:&str)->Result<bool,String>{
 let input=Input{policy:policy.clone(),texts:BTreeMap::new(),facts:BTreeMap::from([("channel".into(),channel.into())]),upload:None};
 let mut env=Env{input:&input,markers:&[],budget:8192,work:None,context_work:WorkBudget::new()};Ok(env.expr(scope)?!=Truth::False)
}
pub(crate) fn mask_label_matches(policy:&Policy,detector:&str,label:&str)->Result<bool,String>{
 let input=Input{policy:policy.clone(),texts:BTreeMap::from([("prompt".into(),vec![format!("[{label}]")])]),facts:BTreeMap::new(),upload:None};
 let mut env=Env{input:&input,markers:&[],budget:8192,work:None,context_work:WorkBudget::new()};let target=policy.detectors.iter().find(|item|item.id==detector).ok_or("Detector unavailable")?;
 Ok(env.matches("prompt",target)?.is_some_and(|matches|!matches.is_empty()))
}

#[cfg(test)]
mod control_query_tests{
    use super::*;
    use serde_json::json;
    fn policy()->Policy{
        serde_json::from_value(json!({"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":true,"journal":false,"detectors":[],
            "rules":[{"id":"synthetic-rule","revision":1,"name":"Synthetic","mode":"active","priority":1,
                "condition":{"op":"contains","field":"prompt","value":"synthetic-term","ignore_case":false,"whole_word":false},
                "scope":{"op":"true"},"consequence":{"action":"block"},"review":false,"message":""}]})).unwrap()
    }
    fn facts(channel:&str,tool:&str,provider:&str)->BTreeMap<String,String>{
        BTreeMap::from([("channel".into(),channel.into()),("tool".into(),tool.into()),("provider".into(),provider.into())])
    }
    #[test]fn control_query_known_tool_channel_and_provider_never_widen(){
        let mut p=policy();p.rules[0].scope=serde_json::from_value(json!({"op":"all","children":[
            {"op":"eq","field":"channel","value":"browser"},{"op":"eq","field":"tool","value":"safari"},{"op":"eq","field":"provider","value":"chatgpt"}]})).unwrap();
        let q=[facts("browser","safari","chatgpt"),facts("native","safari","chatgpt"),facts("browser","chrome","chatgpt"),facts("browser","safari","claude")];
        assert_eq!(control_requirements(&p,&q).unwrap(),vec![true,false,false,false]);
    }
    #[test]fn control_query_xor_negation_and_unknown_use_canonical_truth(){
        let mut p=policy();p.rules[0].scope=serde_json::from_value(json!({"op":"one","children":[
            {"op":"eq","field":"tool","value":"safari"},{"op":"eq","field":"provider","value":"chatgpt"}]})).unwrap();
        assert_eq!(control_requirements(&p,&[facts("browser","safari","chatgpt"),facts("browser","safari","claude"),BTreeMap::new()]).unwrap(),vec![false,true,true]);
        p.rules[0].scope=serde_json::from_value(json!({"op":"not","child":{"op":"eq","field":"tool","value":"chrome"}})).unwrap();
        assert_eq!(control_requirements(&p,&[facts("browser","safari","chatgpt"),facts("browser","chrome","chatgpt")]).unwrap(),vec![true,false]);
    }
    #[test]fn control_query_application_uses_case_insensitive_signed_identity(){
        let mut p=policy();p.rules[0].application=Some(Application::Device{id:"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into()});
        let mut matching=facts("browser","safari","chatgpt");matching.insert("device_id".into(),"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA".into());
        let mut different=matching.clone();different.insert("device_id".into(),"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".into());
        assert_eq!(control_requirements(&p,&[matching,different,BTreeMap::new()]).unwrap(),vec![true,false,true]);
    }
    #[test]fn control_query_known_false_condition_does_not_require_custody(){
        let mut p=policy();p.rules[0].condition=serde_json::from_value(json!({"op":"all","children":[
            {"op":"eq","field":"tool","value":"chrome"},{"op":"contains","field":"prompt","value":"synthetic","ignore_case":false,"whole_word":false}]})).unwrap();
        assert_eq!(control_requirements(&p,&[facts("browser","safari","chatgpt"),facts("browser","chrome","chatgpt")]).unwrap(),vec![false,true]);
    }
    #[test]fn control_query_disabled_simulated_observation_and_native_switch_are_distinct(){
        let mut p=policy();let q=[facts("browser","safari","chatgpt"),facts("native","synthetic","chatgpt")];
        p.native_inspection=false;assert_eq!(control_requirements(&p,&q).unwrap(),vec![true,false]);
        p.inspection=false;assert_eq!(control_requirements(&p,&q).unwrap(),vec![false,false]);p.inspection=true;
        for mode in [Mode::Disabled,Mode::Simulation]{p.rules[0].mode=mode;assert_eq!(control_requirements(&p,&q).unwrap(),vec![false,false]);}
        p.rules[0].mode=Mode::Active;p.rules[0].consequence=Effect::Observe;assert_eq!(control_requirements(&p,&q).unwrap(),vec![false,false]);
    }
    #[test]fn control_query_rejects_invalid_policy_facts_and_oversized_batch(){
        let mut p=policy();p.schema_version=2;assert!(control_requirements(&p,&[]).is_err());p.schema_version=1;
        for q in [BTreeMap::from([("prompt".into(),"synthetic".into())]),BTreeMap::from([("model".into(),"x".repeat(257))]),BTreeMap::from([("tool".into(),"bad\nvalue".into())])]{assert!(control_requirements(&p,&[q]).is_err());}
        assert!(control_requirements(&p,&vec![BTreeMap::new();129]).is_err());
        assert!(control_requirements(&p,&[]).unwrap().is_empty());
    }
    #[test]fn control_query_maximum_batch_and_rules_remain_bounded(){
        let mut p=policy();let template=p.rules[0].clone();p.rules=(0..128).map(|index|{let mut r=template.clone();r.id=format!("rule-{index}");r.condition=Expr::Eq{field:"tool".into(),value:"chrome".into()};r}).collect();
        let q:Vec<_>=(0..128).map(|index|facts("browser","safari",&format!("provider-{index}"))).collect();
        assert_eq!(control_requirements(&p,&q).unwrap(),vec![false;128]);
    }
    #[test]fn control_query_observation_and_simulation_need_inspection_without_control(){
        let mut p=policy();let q=[facts("browser","safari","chatgpt")];
        p.rules[0].consequence=Effect::Observe;
        assert_eq!(requirements_for_facts(&p,&q).unwrap(),vec![TransmissionRequirements{inspection:true,control:false}]);
        p.rules[0].consequence=Effect::Block;p.rules[0].mode=Mode::Simulation;
        assert_eq!(requirements_for_facts(&p,&q).unwrap(),vec![TransmissionRequirements{inspection:true,control:false}]);
        p.rules[0].mode=Mode::Disabled;
        assert_eq!(requirements_for_facts(&p,&q).unwrap(),vec![TransmissionRequirements{inspection:false,control:false}]);
    }
    #[test]fn control_query_agrees_with_full_engine_without_user_text(){
        for scope in [json!({"op":"true"}),json!({"op":"eq","field":"tool","value":"chrome"}),json!({"op":"in","field":"provider","values":["chatgpt"]}),json!({"op":"one","children":[{"op":"eq","field":"channel","value":"browser"},{"op":"eq","field":"provider","value":"chatgpt"}]})]{
            let mut p=policy();p.rules[0].scope=serde_json::from_value(scope).unwrap();
            let q=[facts("browser","safari","chatgpt"),facts("browser","chrome","claude"),BTreeMap::new()];
            let expected:Vec<bool>=q.iter().map(|facts|{
                let output=evaluate(&Input{policy:p.clone(),facts:facts.clone(),texts:BTreeMap::new(),upload:None}).unwrap();
                output.decisions.iter().any(|d|d.mode==Mode::Active&&d.consequence!="observe")
            }).collect();
            assert_eq!(control_requirements(&p,&q).unwrap(),expected);
        }
    }
}
