use crate::model::{
    Catalog, Communication, CoverageStatus, DomainQuery, Entity, EntityKind, Evaluation, Evidence,
    Expression, Fact, Field, Identification, MAX_ENTITIES, MAX_FACTS, MAX_HTTP_PATHS, MAX_INPUT,
    MAX_SIGNATURES, Provider, Relation, RelationKind, Signature, Snapshot, Source, State, VERSION,
    identifier, valid_http_path,
};
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Truth {
    False,
    Unknown,
    True,
}

impl Truth {
    pub fn negate(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => self,
        }
    }
    pub fn all(values: impl Iterator<Item = Self>) -> Self {
        let mut result = Self::True;
        for value in values {
            if value == Self::False {
                return value;
            }
            if value == Self::Unknown {
                result = value;
            }
        }
        result
    }
    pub fn any(values: impl Iterator<Item = Self>) -> Self {
        let mut result = Self::False;
        for value in values {
            if value == Self::True {
                return value;
            }
            if value == Self::Unknown {
                result = value;
            }
        }
        result
    }
}

struct HttpRequirement {
    path: String,
    condition: CompiledExpression,
    fields: Vec<Field>,
}

enum CompiledExpression {
    Eq(Field, String),
    In(Field, Vec<String>),
    Token(Field, String),
    Contains(Field, String),
    Regex(Field, Regex),
    All(Vec<Self>),
    HttpAll(Vec<HttpRequirement>),
    Any(Vec<Self>),
    Not(Box<Self>),
}

fn literal(value: &str) -> Result<(), String> {
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err("Invalid signature literal".into());
    }
    Ok(())
}

impl CompiledExpression {
    fn compile(expression: &Expression, depth: usize, nodes: &mut usize) -> Result<Self, String> {
        *nodes += 1;
        if depth > 12 || *nodes > 128 {
            return Err("Signature condition exceeds its limits".into());
        }
        Ok(match expression {
            Expression::Eq { field, value } => {
                literal(value)?;
                Self::Eq(*field, value.clone())
            }
            Expression::In { field, values } => {
                if values.is_empty() || values.len() > 64 {
                    return Err("Invalid membership values".into());
                }
                for value in values {
                    literal(value)?;
                }
                Self::In(*field, values.clone())
            }
            Expression::Token { field, value } => {
                literal(value)?;
                if value
                    .chars()
                    .any(|c| !c.is_alphanumeric() && c != '_' && c != '-')
                {
                    return Err("Invalid token".into());
                }
                Self::Token(*field, value.clone())
            }
            Expression::Contains { field, value } => {
                literal(value)?;
                Self::Contains(*field, value.clone())
            }
            Expression::Regex { field, value } => {
                literal(value)?;
                let regex = RegexBuilder::new(value)
                    .size_limit(64 * 1024)
                    .dfa_size_limit(64 * 1024)
                    .nest_limit(16)
                    .build()
                    .map_err(|_| "Invalid or excessive regular expression")?;
                Self::Regex(*field, regex)
            }
            Expression::All { args } | Expression::Any { args } => {
                if args.is_empty() || args.len() > 32 {
                    return Err("Invalid condition group".into());
                }
                let compiled = args
                    .iter()
                    .map(|arg| Self::compile(arg, depth + 1, nodes))
                    .collect::<Result<Vec<_>, _>>()?;
                if matches!(expression, Expression::All { .. }) {
                    Self::All(compiled)
                } else {
                    Self::Any(compiled)
                }
            }
            Expression::AllHttpResponses { args } => {
                Self::HttpAll(Self::compile_responses(args, depth, nodes)?)
            }
            Expression::Not { arg } => Self::Not(Box::new(Self::compile(arg, depth + 1, nodes)?)),
        })
    }

    fn compile_responses(
        args: &[Expression],
        depth: usize,
        nodes: &mut usize,
    ) -> Result<Vec<HttpRequirement>, String> {
        if depth != 0 || !(2..=8).contains(&args.len()) {
            return Err(
                "HTTP response groups must be a root condition with 2 to 8 responses".into(),
            );
        }
        let mut paths = BTreeSet::new();
        let mut requirements = vec![];
        for expression in args {
            let Expression::All { args: predicates } = expression else {
                return Err("Each HTTP response must be an all condition".into());
            };
            let selected: Vec<_> = predicates
                .iter()
                .filter_map(|predicate| match predicate {
                    Expression::Eq {
                        field: Field::HttpPath,
                        value,
                    } => Some(value),
                    _ => None,
                })
                .collect();
            if selected.len() != 1
                || !valid_http_path(selected[0])
                || !paths.insert(selected[0].clone())
            {
                return Err("Each HTTP response needs a distinct literal path".into());
            }
            let condition = Self::compile(expression, depth + 1, nodes)?;
            let mut fields = BTreeSet::new();
            condition.fields(&mut fields);
            requirements.push(HttpRequirement {
                path: selected[0].clone(),
                condition,
                fields: fields.into_iter().collect(),
            });
        }
        Ok(requirements)
    }

    fn evaluate(&self, fact: &Fact) -> Truth {
        let check = |field: &Field, predicate: &dyn Fn(&str) -> bool| match fact.fields.get(field) {
            None => Truth::Unknown,
            Some(values) => {
                if values.iter().any(|v| predicate(v)) {
                    Truth::True
                } else {
                    Truth::False
                }
            }
        };
        match self {
            Self::Eq(field, expected) => check(field, &|v| v == expected),
            Self::In(field, expected) => check(field, &|v| expected.iter().any(|e| e == v)),
            Self::Contains(field, expected) => check(field, &|v| v.contains(expected)),
            Self::Regex(field, regex) => check(field, &|v| regex.is_match(v)),
            Self::Token(field, expected) => check(field, &|v| {
                v.split(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
                    .any(|t| t == expected)
            }),
            Self::All(args) => Truth::all(args.iter().map(|arg| arg.evaluate(fact))),
            Self::Any(args) => Truth::any(args.iter().map(|arg| arg.evaluate(fact))),
            Self::Not(arg) => arg.evaluate(fact).negate(),
            Self::HttpAll(_) => Truth::Unknown,
        }
    }

    fn fields(&self, output: &mut BTreeSet<Field>) {
        match self {
            Self::Eq(f, _)
            | Self::In(f, _)
            | Self::Token(f, _)
            | Self::Contains(f, _)
            | Self::Regex(f, _) => {
                output.insert(*f);
            }
            Self::All(args) | Self::Any(args) => {
                for arg in args {
                    arg.fields(output);
                }
            }
            Self::Not(arg) => arg.fields(output),
            Self::HttpAll(args) => {
                for arg in args {
                    arg.condition.fields(output);
                }
            }
        }
    }
}

struct CompiledSignature {
    signature: Signature,
    condition: CompiledExpression,
    fields: Vec<Field>,
    cost: usize,
}

impl CompiledSignature {
    /// Evidence of one response per requirement, or why the correlation is not true.
    fn correlate(
        &self,
        paths: &BTreeMap<&str, Vec<&Fact>>,
        run: &mut Run<'_>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<Result<Vec<Evidence>, Truth>, String> {
        let CompiledExpression::HttpAll(requirements) = &self.condition else {
            return Ok(Err(Truth::False));
        };
        let mut proofs = vec![];
        for requirement in requirements {
            let Some(facts) = paths.get(requirement.path.as_str()) else {
                return Ok(Err(Truth::Unknown));
            };
            match find_response(requirement, facts, self.cost, run, cancelled)? {
                Ok(fact) => proofs.push(evidence(fact, &requirement.fields)),
                Err(truth) => return Ok(Err(truth)),
            }
        }
        Ok(Ok(proofs))
    }
}

pub struct Engine {
    providers: BTreeMap<String, String>,
    provider_ids: BTreeSet<String>,
    signatures: Vec<CompiledSignature>,
    http_signatures: Vec<usize>,
    by_source: BTreeMap<Source, Vec<usize>>,
    by_value: BTreeMap<(Source, Field, String), Vec<usize>>,
    indexed_fields: BTreeSet<(Source, Field)>,
    by_missing: BTreeMap<(Source, Field), Vec<usize>>,
}

fn anchor(expression: &Expression) -> Option<(Field, Vec<String>)> {
    match expression {
        Expression::Eq { field, value } => Some((*field, vec![value.clone()])),
        Expression::In { field, values } => Some((*field, values.clone())),
        Expression::All { args } => args.iter().find_map(anchor),
        _ => None,
    }
}
fn literal_bytes(expression: &Expression) -> usize {
    match expression {
        Expression::Eq { value, .. }
        | Expression::Token { value, .. }
        | Expression::Contains { value, .. }
        | Expression::Regex { value, .. } => value.len(),
        Expression::In { values, .. } => values.iter().map(String::len).sum(),
        Expression::All { args }
        | Expression::Any { args }
        | Expression::AllHttpResponses { args } => args.iter().map(literal_bytes).sum(),
        Expression::Not { arg } => literal_bytes(arg),
    }
}

fn source_field(source: Source, field: Field) -> bool {
    match source {
        Source::Installation => matches!(field, Field::Package | Field::Executable),
        Source::HostDnsQuery => field == Field::RemoteHost,
        Source::HostProcess | Source::GuestProcess | Source::ContainerProcess => {
            matches!(field, Field::Executable | Field::ArgumentToken)
        }
        Source::ContainerMetadata => matches!(
            field,
            Field::ImageRepository
                | Field::ImageDigest
                | Field::ContainerName
                | Field::Label
                | Field::ContainerState
        ),
        Source::Http => matches!(
            field,
            Field::HttpStatus | Field::HttpBody | Field::HttpPath | Field::HttpContentType
        ),
        Source::HostFlow | Source::VmFlow | Source::RuntimeFlow | Source::ContainerFlow => {
            matches!(field, Field::RemoteHost | Field::RemotePort)
        }
    }
}

fn state_allowed(source: Source, state: State) -> bool {
    match source {
        Source::Installation => matches!(state, State::Indication | State::Installed),
        Source::HostProcess | Source::GuestProcess | Source::ContainerProcess => {
            matches!(state, State::Indication | State::Executed)
        }
        Source::ContainerMetadata => state == State::Indication,
        Source::Http => matches!(state, State::Indication | State::InterfaceRecognized),
        // A destination identifies a provider, never the application which
        // generated the connection. Provider definitions have their own model.
        _ => false,
    }
}

fn planned_http_routes(expression: &Expression, paths: &[String]) -> bool {
    match expression {
        Expression::Eq {
            field: Field::HttpPath,
            value,
        } => paths.contains(value),
        Expression::In {
            field: Field::HttpPath,
            values,
        } => values.iter().all(|value| paths.contains(value)),
        Expression::All { args }
        | Expression::Any { args }
        | Expression::AllHttpResponses { args } => {
            args.iter().all(|arg| planned_http_routes(arg, paths))
        }
        Expression::Not { arg } => planned_http_routes(arg, paths),
        _ => true,
    }
}

fn count_regex(expression: &Expression) -> usize {
    match expression {
        Expression::Regex { .. } => 1,
        Expression::All { args }
        | Expression::Any { args }
        | Expression::AllHttpResponses { args } => args.iter().map(count_regex).sum(),
        Expression::Not { arg } => count_regex(arg),
        _ => 0,
    }
}

fn validate_probes(catalog: &Catalog) -> Result<(), String> {
    let mut paths = BTreeSet::new();
    if catalog.http_paths.is_empty()
        || catalog.http_paths.len() > MAX_HTTP_PATHS
        || catalog
            .http_paths
            .iter()
            .any(|path| !valid_http_path(path) || !paths.insert(path))
    {
        return Err("Invalid discovery HTTP probe paths".into());
    }
    let mut ports = BTreeSet::new();
    if catalog.http_ports.len() > 64
        || catalog
            .http_ports
            .iter()
            .any(|port| *port == 0 || !ports.insert(*port))
    {
        return Err("Invalid discovery HTTP candidate ports".into());
    }
    Ok(())
}

fn valid_provider_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-".contains(&b))
}

fn valid_provider_host(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// Returns the provider of each hostname, and every provider identifier.
fn compile_providers(
    providers: &[Provider],
) -> Result<(BTreeMap<String, String>, BTreeSet<String>), String> {
    if providers.len() > 64 {
        return Err("Too many discovery providers".into());
    }
    let mut hosts = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for provider in providers {
        if !valid_provider_id(&provider.id)
            || !ids.insert(provider.id.clone())
            || provider.hosts.is_empty()
            || provider.hosts.len() > 32
        {
            return Err("Invalid discovery provider".into());
        }
        for host in &provider.hosts {
            if !valid_provider_host(host)
                || hosts.insert(host.clone(), provider.id.clone()).is_some()
                || hosts.len() > 1024
            {
                return Err("Invalid or ambiguous discovery provider hostname".into());
            }
        }
    }
    Ok((hosts, ids))
}

fn valid_signature_metadata(signature: &Signature) -> bool {
    identifier(&signature.id)
        && identifier(&signature.application_id)
        && signature.revision != 0
        && !signature.name.is_empty()
        && signature.name.len() <= 120
        && !signature.name.chars().any(char::is_control)
        && !signature.provenance.is_empty()
        && signature.provenance.len() <= 256
        && !signature.sources.is_empty()
        && signature.sources.len() <= 4
}

/// What the signatures compiled so far cost, across the whole catalog.
#[derive(Default)]
struct CatalogCost {
    bytes: usize,
    regexes: usize,
    nodes: usize,
}

impl CatalogCost {
    fn charge(&mut self, condition: &Expression, nodes: usize) -> Result<(), String> {
        self.bytes += literal_bytes(condition);
        if self.bytes > 512 * 1024 {
            return Err("Discovery literal budget exceeded".into());
        }
        self.regexes += count_regex(condition);
        if self.regexes > 64 {
            return Err("Discovery regex budget exceeded".into());
        }
        self.nodes += nodes;
        if self.nodes > 8_192 {
            return Err("Discovery catalog complexity exceeds its limit".into());
        }
        Ok(())
    }
}

/// Evidence keeps the names of the signature fields the fact carries, never their values.
fn evidence(fact: &Fact, fields: &[Field]) -> Evidence {
    Evidence {
        fact_id: fact.id.clone(),
        source: fact.source,
        observed_at: fact.observed_at,
        fields: fields
            .iter()
            .filter(|field| fact.fields.contains_key(field))
            .copied()
            .collect(),
    }
}

fn check_cancelled(cancelled: &impl Fn() -> bool) -> Result<(), String> {
    if cancelled() {
        return Err("Discovery evaluation cancelled".into());
    }
    Ok(())
}

/// One evaluation in progress. Once `output.saturated` is set, nothing more is evaluated.
struct Run<'a> {
    output: Evaluation,
    work: usize,
    identified: BTreeMap<(&'a str, usize), usize>,
    contacted: BTreeSet<(&'a str, &'a str)>,
    queried: BTreeSet<(&'a str, &'a str)>,
}

impl Run<'_> {
    fn charge(&mut self, cost: usize) -> Result<(), String> {
        self.work = self.work.saturating_add(cost);
        if self.work > 1_000_000 {
            return Err("Discovery evaluation exceeds its work budget".into());
        }
        Ok(())
    }

    fn identify(&mut self, signature: &Signature, entity: &str, evidence: Vec<Evidence>) {
        if self.output.identifications.len() >= 4096 {
            self.output.saturated = true;
            return;
        }
        self.output.identifications.push(Identification {
            application_id: signature.application_id.clone(),
            signature_id: signature.id.clone(),
            entity_id: entity.into(),
            signature_revision: signature.revision,
            state: signature.state,
            evidence,
        });
    }
}

/// The path of a recent response with one path, one valid status, one body and
/// at most one content type: only such a response can take part in a correlation.
fn correlated_path(fact: &Fact, observed_at: i64) -> Option<&str> {
    if fact.source != Source::Http || observed_at.saturating_sub(fact.observed_at) > 60 {
        return None;
    }
    let single = |field: Field| {
        fact.fields
            .get(&field)
            .filter(|values| values.len() == 1)
            .map(|values| values[0].as_str())
    };
    let path = single(Field::HttpPath)?;
    let status = single(Field::HttpStatus)?;
    single(Field::HttpBody)?;
    let valid = status
        .parse::<u16>()
        .is_ok_and(|value| (100..=599).contains(&value))
        && fact
            .fields
            .get(&Field::HttpContentType)
            .is_none_or(|values| values.len() == 1);
    valid.then_some(path)
}

/// Looks for one response satisfying the requirement. Without one, an unknown
/// response keeps the whole correlation unknown.
fn find_response<'a>(
    requirement: &HttpRequirement,
    facts: &[&'a Fact],
    cost: usize,
    run: &mut Run<'_>,
    cancelled: &impl Fn() -> bool,
) -> Result<Result<&'a Fact, Truth>, String> {
    let mut missing = Truth::False;
    for fact in facts {
        check_cancelled(cancelled)?;
        run.charge(cost)?;
        match requirement.condition.evaluate(fact) {
            Truth::True => return Ok(Ok(fact)),
            Truth::Unknown => missing = Truth::Unknown,
            Truth::False => (),
        }
    }
    Ok(Err(missing))
}

impl Engine {
    pub fn compile(catalog: &Catalog) -> Result<Self, String> {
        validate_probes(catalog)?;
        if catalog.version != VERSION
            || catalog.revision == 0
            || catalog.signatures.len() > MAX_SIGNATURES
        {
            return Err("Unsupported or excessive discovery catalog".into());
        }
        let (providers, provider_ids) = compile_providers(&catalog.providers)?;
        let mut engine = Self {
            providers,
            provider_ids,
            signatures: Vec::new(),
            http_signatures: Vec::new(),
            by_source: BTreeMap::new(),
            by_value: BTreeMap::new(),
            indexed_fields: BTreeSet::new(),
            by_missing: BTreeMap::new(),
        };
        let mut ids = BTreeSet::new();
        let mut cost = CatalogCost::default();
        for signature in &catalog.signatures {
            if !valid_signature_metadata(signature) || !ids.insert(signature.id.clone()) {
                return Err("Invalid discovery signature metadata".into());
            }
            let mut nodes = 0;
            let condition = CompiledExpression::compile(&signature.condition, 0, &mut nodes)?;
            if !planned_http_routes(&signature.condition, &catalog.http_paths) {
                return Err("Signature HTTP path is missing from http_paths".into());
            }
            cost.charge(&signature.condition, nodes)?;
            engine.add(signature, condition, nodes)?;
        }
        Ok(engine)
    }

    fn add(
        &mut self,
        signature: &Signature,
        condition: CompiledExpression,
        cost: usize,
    ) -> Result<(), String> {
        let mut fields = BTreeSet::new();
        condition.fields(&mut fields);
        let unique: BTreeSet<_> = signature.sources.iter().copied().collect();
        if unique.len() != signature.sources.len() {
            return Err("Duplicate signature source".into());
        }
        let correlated = matches!(&condition, CompiledExpression::HttpAll(_));
        if correlated {
            if signature.sources != vec![Source::Http] {
                return Err("HTTP response groups require only the HTTP source".into());
            }
            self.http_signatures.push(self.signatures.len());
        }
        for source in &signature.sources {
            if !state_allowed(*source, signature.state)
                || fields.iter().any(|f| !source_field(*source, *f))
            {
                return Err("Signature exceeds source capabilities".into());
            }
            if !correlated {
                self.index(*source, &signature.condition);
            }
        }
        self.signatures.push(CompiledSignature {
            signature: signature.clone(),
            condition,
            fields: fields.into_iter().collect(),
            cost,
        });
        Ok(())
    }

    // Makes the signature about to be added reachable from the facts of one source.
    fn index(&mut self, source: Source, condition: &Expression) {
        let position = self.signatures.len();
        let Some((field, values)) = anchor(condition) else {
            self.by_source.entry(source).or_default().push(position);
            return;
        };
        self.indexed_fields.insert((source, field));
        self.by_missing
            .entry((source, field))
            .or_default()
            .push(position);
        for value in values {
            self.by_value
                .entry((source, field, value))
                .or_default()
                .push(position);
        }
    }

    pub fn evaluate(&self, snapshot: &Snapshot) -> Result<Evaluation, String> {
        self.evaluate_with_cancel(snapshot, || false)
    }

    pub fn evaluate_with_cancel(
        &self,
        snapshot: &Snapshot,
        cancelled: impl Fn() -> bool,
    ) -> Result<Evaluation, String> {
        validate_snapshot(snapshot)?;
        let mut run = Run {
            output: Evaluation {
                identifications: Vec::new(),
                communications: Vec::new(),
                queries: Vec::new(),
                evaluated_facts: 0,
                unknown_conditions: 0,
                saturated: false,
            },
            work: 0,
            identified: BTreeMap::new(),
            contacted: BTreeSet::new(),
            queried: BTreeSet::new(),
        };
        for fact in &snapshot.facts {
            check_cancelled(&cancelled)?;
            run.output.evaluated_facts += 1;
            self.match_signatures(fact, &mut run)?;
            if !run.output.saturated {
                self.match_providers(fact, &mut run);
            }
            if run.output.saturated {
                return Ok(run.output);
            }
        }
        if !self.http_signatures.is_empty() {
            self.correlate_responses(snapshot, &mut run, &cancelled)?;
        }
        Ok(run.output)
    }

    fn candidates(&self, fact: &Fact) -> BTreeSet<usize> {
        let mut candidates: BTreeSet<usize> = self
            .by_source
            .get(&fact.source)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        for ((source, field), indexes) in &self.by_missing {
            if *source == fact.source && !fact.fields.contains_key(field) {
                candidates.extend(indexes);
            }
        }
        for (field, values) in &fact.fields {
            if !self.indexed_fields.contains(&(fact.source, *field)) {
                continue;
            }
            for value in values {
                if let Some(indexes) = self.by_value.get(&(fact.source, *field, value.clone())) {
                    candidates.extend(indexes);
                }
            }
        }
        candidates
    }

    fn match_signatures<'a>(&self, fact: &'a Fact, run: &mut Run<'a>) -> Result<(), String> {
        for index in self.candidates(fact) {
            let signature = &self.signatures[index];
            run.charge(signature.cost)?;
            match signature.condition.evaluate(fact) {
                Truth::True => {
                    let evidence = evidence(fact, &signature.fields);
                    let key = (fact.entity_id.as_str(), index);
                    if let Some(position) = run.identified.get(&key) {
                        let known = &mut run.output.identifications[*position].evidence;
                        if known.len() < 8 {
                            known.push(evidence);
                        }
                        continue;
                    }
                    run.identified.insert(key, run.output.identifications.len());
                    run.identify(&signature.signature, &fact.entity_id, vec![evidence]);
                    if run.output.saturated {
                        return Ok(());
                    }
                }
                Truth::Unknown => run.output.unknown_conditions += 1,
                Truth::False => (),
            }
        }
        Ok(())
    }

    fn match_providers<'a>(&'a self, fact: &'a Fact, run: &mut Run<'a>) {
        if !matches!(
            fact.source,
            Source::HostFlow
                | Source::VmFlow
                | Source::RuntimeFlow
                | Source::ContainerFlow
                | Source::HostDnsQuery
        ) {
            return;
        }
        for host in fact.fields.get(&Field::RemoteHost).into_iter().flatten() {
            let normalized = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
            let Some(provider) = self.providers.get(&normalized).map(String::as_str) else {
                continue;
            };
            let key = (fact.entity_id.as_str(), provider);
            let query = fact.source == Source::HostDnsQuery;
            let (seen, recorded) = if query {
                (&mut run.queried, run.output.queries.len())
            } else {
                (&mut run.contacted, run.output.communications.len())
            };
            if !seen.insert(key) {
                continue;
            }
            if recorded >= 4096 {
                run.output.saturated = true;
                return;
            }
            let entity_id = fact.entity_id.clone();
            let provider = provider.into();
            let evidence = evidence(fact, &[Field::RemoteHost]);
            if query {
                run.output.queries.push(DomainQuery {
                    entity_id,
                    provider,
                    evidence,
                });
            } else {
                run.output.communications.push(Communication {
                    entity_id,
                    provider,
                    evidence,
                });
            }
        }
    }

    fn correlate_responses(
        &self,
        snapshot: &Snapshot,
        run: &mut Run<'_>,
        cancelled: &impl Fn() -> bool,
    ) -> Result<(), String> {
        let mut responses: BTreeMap<&str, BTreeMap<&str, Vec<&Fact>>> = BTreeMap::new();
        for fact in &snapshot.facts {
            check_cancelled(cancelled)?;
            if let Some(path) = correlated_path(fact, snapshot.observed_at) {
                responses
                    .entry(&fact.entity_id)
                    .or_default()
                    .entry(path)
                    .or_default()
                    .push(fact);
            }
        }
        for (entity, paths) in responses {
            for index in &self.http_signatures {
                check_cancelled(cancelled)?;
                run.charge(1)?;
                match self.signatures[*index].correlate(&paths, run, cancelled)? {
                    Err(Truth::Unknown) => run.output.unknown_conditions += 1,
                    Err(_) => (),
                    Ok(evidence) => {
                        run.identify(&self.signatures[*index].signature, entity, evidence)
                    }
                }
                if run.output.saturated {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn has_provider(&self, id: &str) -> bool {
        self.provider_ids.contains(id)
    }
}

pub fn provider(host: &str) -> Option<&'static str> {
    if host.len() > 253 || !host.is_ascii() {
        return None;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.eq_ignore_ascii_case("api.openai.com") {
        Some("openai")
    } else if host.eq_ignore_ascii_case("api.anthropic.com") {
        Some("anthropic")
    } else if host.eq_ignore_ascii_case("generativelanguage.googleapis.com") {
        Some("google")
    } else if host.eq_ignore_ascii_case("api.mistral.ai") {
        Some("mistral")
    } else {
        None
    }
}

// Shared by full snapshots and borrowed report evidence. Identity-set uniqueness
// belongs to the surrounding snapshot/report, not to this scalar contract.
fn valid_fact_metadata(
    kind: EntityKind,
    source: Source,
    id: &str,
    observed_at: i64,
    snapshot_observed_at: i64,
    fields: usize,
) -> bool {
    let valid_kind = match source {
        Source::HostProcess | Source::GuestProcess | Source::ContainerProcess => kind == EntityKind::Process,
        Source::ContainerMetadata => kind == EntityKind::Container,
        Source::Http => kind == EntityKind::Endpoint,
        Source::VmFlow => matches!(kind, EntityKind::Vm | EntityKind::Wsl),
        Source::RuntimeFlow => kind == EntityKind::Runtime,
        Source::ContainerFlow => kind == EntityKind::Container,
        Source::HostFlow => matches!(kind, EntityKind::Host | EntityKind::Process),
        Source::Installation | Source::HostDnsQuery => kind == EntityKind::Host,
    };
    valid_kind
        && identifier(id)
        && observed_at >= 0
        && observed_at <= snapshot_observed_at
        && (source != Source::HostDnsQuery || snapshot_observed_at.saturating_sub(observed_at) <= 3600)
        && fields <= 8
}

// The report has already validated its complete entity/relationship/coverage
// snapshot, and its caller has checked the evidence's nonempty bounded fields.
// Evidence carries field names only: there are no raw values to size or copy.
pub(crate) fn validate_evidence_fact(
    evidence: &Evidence,
    kind: EntityKind,
    snapshot_observed_at: i64,
) -> Result<(), String> {
    if !valid_fact_metadata(kind, evidence.source, &evidence.fact_id,
        evidence.observed_at, snapshot_observed_at, evidence.fields.len()) {
        return Err("Invalid discovery fact".into());
    }
    if evidence.fields.iter().any(|field| !source_field(evidence.source, *field)) {
        return Err("Unsupported discovery field".into());
    }
    Ok(())
}

pub fn validate_snapshot(snapshot: &Snapshot) -> Result<(), String> {
    if snapshot.version != VERSION
        || !identifier(&snapshot.scope)
        || snapshot.sequence == 0
        || snapshot.observed_at < 0
        || snapshot.entities.len() > MAX_ENTITIES
        || snapshot.facts.len() > MAX_FACTS
        || snapshot.relations.len() > MAX_ENTITIES
        || snapshot.coverage.len() > 256
    {
        return Err("Invalid discovery snapshot limits".into());
    }
    let entities = validate_entities(&snapshot.entities)?;
    validate_facts(snapshot, &entities)?;
    validate_relations(&snapshot.relations, &entities)?;
    validate_containment(&snapshot.relations)?;
    validate_coverage(snapshot)
}

fn validate_entities(entities: &[Entity]) -> Result<BTreeMap<&str, EntityKind>, String> {
    let mut kinds = BTreeMap::new();
    for entity in entities {
        if !identifier(&entity.id) || kinds.insert(entity.id.as_str(), entity.kind).is_some() {
            return Err("Invalid or duplicate discovery entity".into());
        }
        if let Some(display) = &entity.display {
            let text = |value: &Option<String>, limit: usize| {
                value.as_ref().is_none_or(|s| {
                    !s.is_empty() && s.len() <= limit && !s.chars().any(char::is_control)
                })
            };
            if !text(&display.name, 160)
                || !text(&display.image, 512)
                || display.image.is_some() && entity.kind != EntityKind::Container
                || display.address.is_some_and(|address| {
                    entity.kind != EntityKind::Endpoint
                        || address.port() == 0
                        || address.ip().is_unspecified()
                        || address.ip().is_multicast()
                })
            {
                return Err("Invalid discovery display metadata".into());
            }
        }
    }
    Ok(kinds)
}

fn validate_facts(
    snapshot: &Snapshot,
    entities: &BTreeMap<&str, EntityKind>,
) -> Result<(), String> {
    let mut ids = BTreeSet::new();
    let mut bytes = 0usize;
    for fact in &snapshot.facts {
        let kind = entities
            .get(fact.entity_id.as_str())
            .ok_or("Unknown discovery entity")?;
        if !valid_fact_metadata(*kind, fact.source, &fact.id, fact.observed_at,
            snapshot.observed_at, fact.fields.len()) || !ids.insert(fact.id.as_str())
        {
            return Err("Invalid discovery fact".into());
        }
        for (field, values) in &fact.fields {
            if !source_field(fact.source, *field) || values.len() > 64 {
                return Err("Unsupported discovery field".into());
            }
            for value in values {
                let limit = if *field == Field::HttpBody {
                    65_536
                } else {
                    1024
                };
                bytes = bytes.saturating_add(value.len());
                if value.len() > limit || bytes > MAX_INPUT {
                    return Err("Discovery fields exceed their limits".into());
                }
            }
        }
    }
    Ok(())
}

fn related_kinds(relation: RelationKind, from: EntityKind, to: EntityKind) -> bool {
    match relation {
        RelationKind::Contains => match from {
            EntityKind::Host => matches!(
                to,
                EntityKind::Vm | EntityKind::Wsl | EntityKind::Runtime | EntityKind::Process
            ),
            EntityKind::Vm | EntityKind::Wsl => matches!(
                to,
                EntityKind::Vm | EntityKind::Runtime | EntityKind::Process
            ),
            EntityKind::Runtime => to == EntityKind::Container,
            EntityKind::Container => matches!(
                to,
                EntityKind::Process | EntityKind::Runtime | EntityKind::Vm
            ),
            EntityKind::Process => to == EntityKind::Process,
            EntityKind::Endpoint => false,
        },
        RelationKind::OwnsEndpoint
        | RelationKind::PublishedEndpoint
        | RelationKind::ObservedOrigin => {
            from != EntityKind::Endpoint && to == EntityKind::Endpoint
        }
    }
}

fn validate_relations(
    rows: &[Relation],
    entities: &BTreeMap<&str, EntityKind>,
) -> Result<(), String> {
    let mut relations = BTreeSet::new();
    for relation in rows {
        if relation.from == relation.to
            || !entities.contains_key(relation.from.as_str())
            || !entities.contains_key(relation.to.as_str())
            || !identifier(&relation.source)
            || !relations.insert((
                relation.from.as_str(),
                relation.to.as_str(),
                format!("{:?}", relation.kind),
            ))
        {
            return Err("Invalid discovery relationship".into());
        }
        let from = entities[relation.from.as_str()];
        let to = entities[relation.to.as_str()];
        if !related_kinds(relation.kind, from, to) {
            return Err("Invalid discovery relationship kinds".into());
        }
    }
    Ok(())
}

fn validate_containment(relations: &[Relation]) -> Result<(), String> {
    // Cycles in containment would make the UI and attribution graph ambiguous.
    let mut parents: BTreeMap<&str, &str> = BTreeMap::new();
    for relation in relations
        .iter()
        .filter(|r| r.kind == RelationKind::Contains)
    {
        if parents.insert(&relation.to, &relation.from).is_some() {
            return Err("Multiple discovery containment parents".into());
        }
    }
    for child in parents.keys() {
        let mut current = *child;
        for depth in 0..=32 {
            match parents.get(current) {
                None => break,
                Some(parent) => {
                    if depth == 32 {
                        return Err("Cyclic or excessive discovery containment".into());
                    }
                    current = parent;
                }
            }
        }
    }
    Ok(())
}

fn validate_coverage(snapshot: &Snapshot) -> Result<(), String> {
    let mut coverage_ids = BTreeSet::new();
    for coverage in &snapshot.coverage {
        if !identifier(&coverage.scope)
            || !coverage_ids.insert((&coverage.scope, &coverage.adapter))
            || !identifier(&coverage.adapter)
            || coverage.checked_at < 0
            || coverage.checked_at > snapshot.observed_at
            || (coverage.complete && coverage.status != CoverageStatus::Available)
        {
            return Err("Invalid discovery coverage".into());
        }
    }
    if snapshot.complete
        && snapshot
            .coverage
            .iter()
            .any(|c| c.status != CoverageStatus::Disabled && !c.complete)
    {
        return Err("Partial discovery coverage cannot finalize a complete snapshot".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "evidence_fact_tests.rs"]
mod evidence_fact_tests;
