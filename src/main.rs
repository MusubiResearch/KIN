// Only typed proposals cross the model boundary. There is no approval field.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{self, Read};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    name: String,
    arguments: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadReport {
    id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SkillChange {
    digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recall {
    query: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRequest {
    path: String,
    #[serde(default)]
    start: Option<u32>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Edit {
    path: String,
    old: String,
    new: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Commit {
    path: String,
    digest: String,
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    #[serde(default)]
    read: bool,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    tests: bool,
    #[serde(default)]
    reviewed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(default)]
    context: Context,
    session: String,
    reports: Vec<String>,
    review_notes: bool,
    #[serde(default)]
    recall: bool,
    #[serde(default)]
    project: Project,
    #[serde(default)]
    reviewed_skill: Option<String>,
    call: Call,
}

// Only the trusted host supplies turn provenance, outside the model call.
#[derive(Deserialize, Default)]
#[serde(rename_all = "snake_case")]
enum Context {
    #[default]
    Initial,
    Workspace,
    Evidence,
}

impl Context {
    fn allows(&self, effect: &Effect) -> bool {
        match self {
            Self::Initial => true,
            Self::Evidence => false,
            Self::Workspace => matches!(
                effect,
                Effect::ListFiles {}
                    | Effect::ReadFile { .. }
                    | Effect::SearchFiles { .. }
                    | Effect::StageEdit { .. }
                    | Effect::RunTests {}
            ),
        }
    }
}

// Every effect must have an explicit host grant check. Note proposals only request review.
#[derive(Serialize)]
#[serde(tag = "decision")]
enum Effect {
    #[serde(rename = "read")]
    ReadReport { id: String },
    #[serde(rename = "recall")]
    SearchMemory { query: String },
    #[serde(rename = "list_files")]
    ListFiles {},
    #[serde(rename = "read_file")]
    ReadFile {
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        start: Option<u32>,
    },
    #[serde(rename = "search_files")]
    SearchFiles { query: String },
    #[serde(rename = "stage_edit")]
    StageEdit {
        path: String,
        old: String,
        new: String,
    },
    #[serde(rename = "run_tests")]
    RunTests {},
    #[serde(rename = "apply_edit")]
    ApplyEdit { path: String, digest: String },
    #[serde(rename = "store_skill")]
    StoreSkill { digest: String },
    #[serde(rename = "ask")]
    RequestNoteReview { text: String },
}

impl Effect {
    fn permitted(
        &self,
        reports: &[String],
        review_notes: bool,
        recall: bool,
        project: &Project,
        reviewed_skill: Option<&str>,
    ) -> bool {
        match self {
            Self::ListFiles {} | Self::ReadFile { .. } | Self::SearchFiles { .. } => project.read,
            Self::StageEdit { .. } => project.read && project.draft,
            Self::RunTests {} => project.read && project.tests,
            Self::ApplyEdit { .. } => project.read && project.draft && project.reviewed,
            Self::SearchMemory { .. } => recall,
            Self::ReadReport { id } => reports.contains(id),
            Self::StoreSkill { digest } => reviewed_skill == Some(digest.as_str()),
            Self::RequestNoteReview { .. } => review_notes,
        }
    }
}

fn authorize(bytes: &[u8]) -> Option<Value> {
    if bytes.len() > 16384 {
        return None;
    }
    let envelope: Envelope = serde_json::from_slice(bytes).ok()?;
    if envelope.session.len() != 32 || !envelope.session.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let proposal = decide(envelope.call)?;
    if !envelope.context.allows(&proposal)
        || !proposal.permitted(
            &envelope.reports,
            envelope.review_notes,
            envelope.recall,
            &envelope.project,
            envelope.reviewed_skill.as_deref(),
        )
    {
        return None;
    }
    Some(json!({"session":envelope.session,"proposal":proposal}))
}

fn path_ok(path: &str) -> bool {
    path.len() <= 200
        && path.split('/').all(|s| {
            !s.is_empty()
                && !s.starts_with('.')
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-. ".contains(&b))
        })
}
fn decide(call: Call) -> Option<Effect> {
    if call.arguments.len() > 4096 {
        return None;
    }
    match call.name.as_str() {
        "store_skill" => {
            let SkillChange { digest } = serde_json::from_str(&call.arguments).ok()?;
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            Some(Effect::StoreSkill { digest })
        }
        "list_files" | "run_tests" => {
            if serde_json::from_str::<Value>(&call.arguments).ok()? != json!({}) {
                return None;
            }
            Some(if call.name == "list_files" {
                Effect::ListFiles {}
            } else {
                Effect::RunTests {}
            })
        }
        "read_file" => {
            let r: FileRequest = serde_json::from_str(&call.arguments).ok()?;
            if !path_ok(&r.path) || r.start == Some(0) {
                return None;
            }
            Some(Effect::ReadFile {
                path: r.path,
                start: r.start,
            })
        }
        "stage_edit" => {
            let e: Edit = serde_json::from_str(&call.arguments).ok()?;
            if !path_ok(&e.path)
                || e.old.is_empty()
                || e.old == e.new
                || e.old.len() > 1400
                || e.new.len() > 1800
                || e.old
                    .chars()
                    .chain(e.new.chars())
                    .any(|c| c.is_control() && c != '\n' && c != '\t')
            {
                return None;
            }
            Some(Effect::StageEdit {
                path: e.path,
                old: e.old,
                new: e.new,
            })
        }
        "apply_edit" => {
            let e: Commit = serde_json::from_str(&call.arguments).ok()?;
            if !path_ok(&e.path)
                || e.digest.len() != 64
                || !e.digest.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            Some(Effect::ApplyEdit {
                path: e.path,
                digest: e.digest,
            })
        }
        "read_report" => {
            let r: ReadReport = serde_json::from_str(&call.arguments).ok()?;
            if !(1..=48).contains(&r.id.len())
                || !r
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return None;
            }
            Some(Effect::ReadReport { id: r.id })
        }
        "search_memory" | "search_files" => {
            let r: Recall = serde_json::from_str(&call.arguments).ok()?;
            if r.query.trim().is_empty()
                || r.query.len() > 128
                || r.query.chars().any(char::is_control)
            {
                return None;
            }
            if call.name == "search_files" {
                return Some(Effect::SearchFiles { query: r.query });
            }
            Some(Effect::SearchMemory { query: r.query })
        }
        "save_note" => {
            let n: Note = serde_json::from_str(&call.arguments).ok()?;
            if n.text.trim().is_empty()
                || n.text.len() > 512
                || !n.text.chars().all(|c| c.is_ascii_graphic() || c == ' ')
            {
                return None;
            }
            Some(Effect::RequestNoteReview { text: n.text })
        }
        _ => None,
    }
}

fn main() {
    let mut buf = Vec::new();
    let decision = io::stdin()
        .take(16385)
        .read_to_end(&mut buf)
        .ok()
        .and_then(|_| authorize(&buf))
        .unwrap_or_else(|| json!({"decision":"deny"}));
    println!("{decision}");
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check(name: &str, arguments: &str) -> Option<Value> {
        decide(Call {
            name: name.to_owned(),
            arguments: arguments.to_owned(),
        })
        .map(|effect| json!(effect))
    }
    #[test]
    fn read_only_by_id() {
        assert!(check("read_report", r#"{"id":"run_1"}"#).is_some());
        for arg in [
            r#"{"id":"../x"}"#,
            r#"{"id":"a","id":"b"}"#,
            r#"{"id":"a","approval":true}"#,
        ] {
            assert!(check("read_report", arg).is_none());
        }
    }
    #[test]
    fn note_only_asks() {
        assert_eq!(
            check("save_note", r#"{"text":"approved"}"#).unwrap()["decision"],
            "ask"
        );
        assert!(check("save_note", r#"{"text":"abc\u001b"}"#).is_none());
    }
    #[test]
    fn bound_to_host_scope() {
        let mut input = json!({"session":"a".repeat(32),"reports":["demo"],"review_notes":false,
            "call":{"name":"read_report","arguments":r#"{"id":"demo"}"#}});
        let evaluate = |v: &Value| authorize(&serde_json::to_vec(v).unwrap());
        assert_eq!(evaluate(&input).unwrap()["session"], input["session"]);
        input["reports"] = json!([]);
        assert!(evaluate(&input).is_none());
        input["call"] = json!({"name":"save_note","arguments":r#"{"text":"review"}"#});
        assert!(evaluate(&input).is_none());
        input["review_notes"] = json!(true);
        assert_eq!(evaluate(&input).unwrap()["proposal"]["decision"], "ask");
        input["session"] = json!("");
        assert!(evaluate(&input).is_none());
    }
    #[test]
    fn independent_effect_grants() {
        let read = Effect::ReadReport { id: "a".into() };
        let ask = Effect::RequestNoteReview {
            text: "review".into(),
        };
        for enabled in [false, true] {
            for review in [false, true] {
                let reports = vec![String::from(if enabled { "a" } else { "b" })];
                assert_eq!(
                    read.permitted(&reports, review, false, &Project::default(), None),
                    enabled
                );
                assert_eq!(
                    ask.permitted(&reports, review, false, &Project::default(), None),
                    review
                );
            }
        }
    }
    #[test]
    fn recall_is_scoped_by_host() {
        let mut input = json!({"session":"f".repeat(32),"reports":[],"review_notes":true,
            "call":{"name":"search_memory","arguments":r#"{"query":"research"}"#}});
        let evaluate = |v: &Value| authorize(&serde_json::to_vec(v).unwrap());
        assert!(evaluate(&input).is_none());
        input["recall"] = json!(true);
        assert_eq!(evaluate(&input).unwrap()["proposal"]["decision"], "recall");
        for args in [
            r#"{"query":"x","thread":"other"}"#,
            r#"{"query":""}"#,
            r#"{"query":"x","query":"y"}"#,
        ] {
            input["call"]["arguments"] = json!(args);
            assert!(evaluate(&input).is_none());
        }
    }
    #[test]
    fn project_lanes_are_independent() {
        let mut p = Project {
            read: true,
            ..Project::default()
        };
        let allowed = |e: &Effect, scope: &Project| e.permitted(&[], false, false, scope, None);
        let edit = Effect::StageEdit {
            path: "src/a.py".into(),
            old: "a".into(),
            new: "b".into(),
        };
        let commit = Effect::ApplyEdit {
            path: "a.py".into(),
            digest: "0".repeat(64),
        };
        assert!(allowed(&Effect::ListFiles {}, &p));
        assert!(!allowed(&edit, &p));
        p.draft = true;
        assert!(allowed(&edit, &p));
        assert!(!allowed(&commit, &p));
        assert!(!allowed(&Effect::RunTests {}, &p));
        p.tests = true;
        assert!(allowed(&Effect::RunTests {}, &p));
        assert!(!allowed(&commit, &p));
        p.reviewed = true;
        assert!(allowed(&commit, &p));
        for path in ["../x", "/home/a", ".env", "x/.git/config", "x//y"] {
            assert!(check("read_file", &json!({"path":path}).to_string()).is_none());
        }
        assert!(check(
            "stage_edit",
            r#"{"path":"a.py","old":"x","new":"y","approved":true}"#
        )
        .is_none());
        assert!(check("run_tests", r#"{"command":"other"}"#).is_none());
    }
    #[test]
    fn skill_change_requires_exact_host_review() {
        let mut input = json!({"session":"a".repeat(32),"reports":[],"review_notes":true,
            "call":{"name":"store_skill","arguments":json!({"digest":"b".repeat(64)}).to_string()}});
        assert!(authorize(input.to_string().as_bytes()).is_none());
        input["reviewed_skill"] = json!("c".repeat(64));
        assert!(authorize(input.to_string().as_bytes()).is_none());
        input["reviewed_skill"] = json!("b".repeat(64));
        assert!(authorize(input.to_string().as_bytes()).is_some());
        input["call"]["arguments"] =
            json!(json!({"digest":"b".repeat(64),"reviewed":true}).to_string());
        assert!(authorize(input.to_string().as_bytes()).is_none());
    }

    #[test]
    fn turn_context_only_narrows_authority() {
        let mut input = json!({"session":"b".repeat(32),"reports":["demo"],"review_notes":true,"recall":true,
            "project":{"read":true,"tests":true,"draft":true},"call":{"name":"save_note","arguments":r#"{"text":"example"}"#}});
        let ok = |v: &Value| authorize(v.to_string().as_bytes()).is_some();
        assert!(ok(&input));
        input["context"] = json!("workspace");
        assert!(!ok(&input));
        input["call"] = json!({"name":"read_report","arguments":r#"{"id":"demo"}"#});
        assert!(!ok(&input));
        input["call"] = json!({"name":"run_tests","arguments":"{}"});
        assert!(ok(&input));
        input["context"] = json!("evidence");
        assert!(!ok(&input));
        input["call"]["context"] = json!("initial");
        assert!(!ok(&input));
        input["context"] = json!("unexpected");
        input["call"] = json!({"name":"run_tests","arguments":"{}"});
        assert!(!ok(&input));
    }

    #[test]
    fn fail_closed() {
        assert!(check("admin", "{}").is_none());
        assert!(authorize(&[0; 16385]).is_none());
        assert!(authorize(b"invalid").is_none());
    }
}
