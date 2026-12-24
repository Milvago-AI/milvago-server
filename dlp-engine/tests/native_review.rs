use milvago_dlp_engine::*;
use std::collections::BTreeMap;

fn rule(id:&str,source:&str)->Rule{let mut rule=parse(source).unwrap();rule.id=id.into();rule.mode=Mode::Active;rule}
fn input(rules:Vec<Rule>)->Input{
    Input{policy:Policy{schema_version:1,domain:Domain::Endpoint,inspection:true,native_inspection:true,journal:false,detectors:vec![],rules},
        texts:BTreeMap::from([("prompt".into(),vec!["alpha".into()])]),
        facts:BTreeMap::from([("channel".into(),"native".into()),("tool".into(),"synthetic-tool".into()),("provider".into(),"synthetic".into())]),upload:Some(false)}
}
fn warning()->Rule{rule("warn",r#"WHEN prompt CONTAINS "alpha" SCOPE channel = "native" THEN WARN MESSAGE "Review this request.""#)}

#[test]
fn native_review_requires_explicit_api_and_both_inspection_switches(){
    let data=input(vec![warning()]);assert_eq!(evaluate(&data).unwrap().action,"block");assert_eq!(evaluate_large_unit(&data).unwrap().action,"block");
    let output=evaluate_native_review_unit(&data).unwrap();assert_eq!(output.action,"review");assert!(output.confirmation);assert!(!output.transformed);assert_eq!(output.texts,data.texts);
    for (inspection,native) in [(false,false),(false,true),(true,false)]{
        let mut disabled=data.clone();disabled.policy.inspection=inspection;disabled.policy.native_inspection=native;
        assert!(evaluate_native_review_unit(&disabled).is_err());
    }
    let mut browser=data;browser.facts.insert("channel".into(),"browser".into());assert!(evaluate_native_review_unit(&browser).is_err());
}

#[test]
fn native_review_cannot_be_selected_by_json_operation_or_facts(){
    let data=input(vec![warning()]);
    for command in [serde_json::json!({"op":"evaluate_native_review_unit","input":&data}),serde_json::json!({"op":"evaluate","input":&data,"native_review":true})]{
        let reply:serde_json::Value=serde_json::from_slice(&dispatch(&serde_json::to_vec(&command).unwrap())).unwrap();assert_eq!(reply["ok"],false);
    }
    let reply:serde_json::Value=serde_json::from_slice(&dispatch(&serde_json::to_vec(&serde_json::json!({"op":"evaluate","input":&data})).unwrap())).unwrap();
    assert_eq!(reply["ok"],true);assert_eq!(reply["result"]["action"],"block");
    let mut extra=data;extra.facts.insert("native_review".into(),"true".into());assert!(evaluate_native_review_unit(&extra).is_err());
}

#[test]
fn native_review_second_pass_confirms_only_the_final_transformed_text(){
    let replace=rule("replace",r#"WHEN prompt CONTAINS "alpha" SCOPE channel = "native" THEN REPLACE "alpha" WITH "beta""#);
    let warn=rule("warn",r#"WHEN prompt CONTAINS "beta" SCOPE channel = "native" THEN WARN MESSAGE "Review the changed request.""#);
    let data=input(vec![replace,warn]);assert!(evaluate_large_unit(&data).is_err());
    let output=evaluate_native_review_unit(&data).unwrap();assert_eq!(output.action,"review");assert!(output.confirmation&&output.transformed);
    assert_eq!(output.texts["prompt"],vec!["beta"]);assert_eq!(output.reason,"Review the changed request.");
}

#[test]
fn native_review_block_and_unknown_scope_override_confirmation(){
    let block=rule("block",r#"WHEN prompt CONTAINS "alpha" SCOPE channel = "native" THEN BLOCK"#);
    let data=input(vec![warning(),block]);let output=evaluate_native_review_unit(&data).unwrap();
    assert_eq!(output.action,"block");assert!(!output.confirmation);assert_eq!(output.texts,data.texts);
    let mut unknown=warning();unknown.scope=Expr::Eq{field:"model".into(),value:"unobserved".into()};
    let output=evaluate_native_review_unit(&input(vec![unknown])).unwrap();assert_eq!(output.action,"block");assert_eq!(output.reason,"control_unavailable");assert!(!output.confirmation);
}

#[test]
fn native_review_keeps_unit_limits_and_unknown_schema_closed(){
    let mut data=input(vec![warning()]);data.texts.insert("prompt".into(),vec!["x".repeat(MAX_LARGE_UNIT_TEXT+1)]);assert!(evaluate_native_review_unit(&data).is_err());
    data.texts.insert("prompt".into(),vec!["x".into();MAX_LARGE_UNIT_VALUES+1]);assert!(evaluate_native_review_unit(&data).is_err());
    data.texts.insert("prompt".into(),vec!["alpha".into()]);data.policy.schema_version=2;assert!(evaluate_native_review_unit(&data).is_err());
}

#[test]
fn native_review_authoring_analysis_is_distinct_from_legacy_options(){
    let data=input(vec![warning()]);let warning_rule=&data.policy.rules[0];
    assert!(!consequences::options(&data.policy,warning_rule).unwrap().valid);
    let current=consequences::options_native_review(&data.policy,warning_rule).unwrap();assert!(current.valid&&current.warn&&current.review);
    let mut replacement=rule("replace",r#"WHEN prompt CONTAINS "alpha" SCOPE channel = "native" THEN REPLACE "alpha" WITH "beta""#);
    replacement.review=true;
    assert!(!consequences::options(&data.policy,&replacement).unwrap().valid);
    assert!(consequences::options_native_review(&data.policy,&replacement).unwrap().valid);
}
