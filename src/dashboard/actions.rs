//! Action catalog, command construction and the child-process runner for the
//! dashboard's Run panel.

use anyhow::{Result, bail};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::Instant;

/// Maximum retained output lines; older lines are dropped.
pub const MAX_LINES: usize = 5000;

const PROFILE_CHOICES: &[&str] = &["safe", "balanced", "aggressive"];
const FORMAT_CHOICES: &[&str] = &["json", "csv", "markdown", "html"];
const INTEL_CHOICES: &[&str] = &["status", "update", "kev"];
const SCOPE_CHOICES: &[&str] = &["show", "check"];
const BOOL_CHOICES: &[&str] = &["no", "yes"];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Text,
    Choice,
    Switch,
}

pub struct Field {
    pub key: &'static str,
    pub label: &'static str,
    pub value: String,
    pub placeholder: &'static str,
    pub required: bool,
    pub kind: Kind,
    pub choices: &'static [&'static str],
}

impl Field {
    fn text(key: &'static str, label: &'static str, placeholder: &'static str, required: bool) -> Self {
        Self {
            key,
            label,
            value: String::new(),
            placeholder,
            required,
            kind: Kind::Text,
            choices: &[],
        }
    }

    fn choice(
        key: &'static str,
        label: &'static str,
        choices: &'static [&'static str],
        default: &'static str,
    ) -> Self {
        Self {
            key,
            label,
            value: default.to_string(),
            placeholder: "",
            required: true,
            kind: Kind::Choice,
            choices,
        }
    }

    fn switch(key: &'static str, label: &'static str, default: &'static str) -> Self {
        Self {
            key,
            label,
            value: default.to_string(),
            placeholder: "",
            required: false,
            kind: Kind::Switch,
            choices: BOOL_CHOICES,
        }
    }
}

pub struct Action {
    pub id: &'static str,
    pub title: &'static str,
    pub fields: Vec<Field>,
}

/// The full Run-panel catalog: scan, discover, assess, risk, enumerate,
/// report, intel, scope and audit.
pub fn catalog() -> Vec<Action> {
    vec![
        Action {
            id: "scan",
            title: "Scan targets",
            fields: vec![
                Field::text("target", "target", "10.0.0.0/24", true),
                Field::text("ports", "ports", "3000,22,443", false),
                Field::choice("profile", "profile", PROFILE_CHOICES, "balanced"),
                Field::switch("fingerprint", "fingerprint", "no"),
                Field::text("output", "output", "scan.json", false),
            ],
        },
        Action {
            id: "discover",
            title: "Discover hosts",
            fields: vec![
                Field::text("target", "target", "10.0.0.0/24", true),
                Field::choice("profile", "profile", PROFILE_CHOICES, "balanced"),
                Field::text("output", "output", "hosts.json", false),
            ],
        },
        Action {
            id: "assess",
            title: "Assess scan",
            fields: vec![
                Field::text("input", "input", "scan.json", true),
                Field::text("output", "output", "findings.json", false),
            ],
        },
        Action {
            id: "risk",
            title: "Prioritize risk",
            fields: vec![
                Field::text("input", "input", "findings.json", true),
                Field::text("output", "output", "risk.json", false),
            ],
        },
        Action {
            id: "enumerate",
            title: "Build inventory",
            fields: vec![
                Field::text("input", "input", "scan.json", true),
                Field::text("output", "output", "inventory.json", false),
            ],
        },
        Action {
            id: "report",
            title: "Export report",
            fields: vec![
                Field::text("input", "input", "scan.json", true),
                Field::text("inventory", "inventory", "inventory.json", false),
                Field::text("findings", "findings", "findings.json", false),
                Field::text("risk", "risk", "risk.json", false),
                Field::text("local-audit", "local-audit", "audit.json", false),
                Field::choice("format", "format", FORMAT_CHOICES, "html"),
                Field::text("output", "output", "report.html", false),
            ],
        },
        Action {
            id: "intel",
            title: "Intel query",
            fields: vec![Field::choice("mode", "mode", INTEL_CHOICES, "status")],
        },
        Action {
            id: "scope",
            title: "Scope check",
            fields: vec![
                Field::choice("mode", "mode", SCOPE_CHOICES, "show"),
                Field::text("target", "target", "10.0.0.0/24", false),
            ],
        },
        Action {
            id: "audit",
            title: "Local posture audit",
            fields: vec![
                Field {
                    value: "syntrix-scope.toml".to_string(),
                    ..Field::text("scope-file", "scope-file", "syntrix-scope.toml", true)
                },
                Field::text("authorize", "authorize", "ENGAGEMENT-REF", true),
                Field::text("output", "output", "local-audit.json", false),
            ],
        },
    ]
}

/// Validate the current field values and assemble the child argv.
///
/// The dashboard's `--scope` is forwarded to every command except `audit`,
/// which carries its own `--scope` field (a duplicate flag would be a clap
/// error).
pub fn build(action: &Action, scope: Option<&Path>) -> Result<Vec<String>> {
    for f in &action.fields {
        let v = f.value.trim();
        if f.required && v.is_empty() {
            bail!("{} is required", f.label);
        }
        if !f.choices.is_empty() && !v.is_empty() && !f.choices.contains(&v) {
            bail!("{} must be one of: {}", f.label, f.choices.join(", "));
        }
    }
    let get = |k: &str| {
        action
            .fields
            .iter()
            .find(|f| f.key == k)
            .map(|f| f.value.trim())
            .unwrap_or("")
    };
    let mut argv = vec![action.id.to_string()];
    match action.id {
        "scan" => {
            argv.push(get("target").to_string());
            if !get("ports").is_empty() {
                argv.push("-p".to_string());
                argv.push(get("ports").to_string());
            }
            argv.push("--profile".to_string());
            argv.push(get("profile").to_string());
            if get("fingerprint") == "yes" {
                argv.push("--fingerprint".to_string());
            }
            if !get("output").is_empty() {
                argv.push("-o".to_string());
                argv.push(get("output").to_string());
            }
        }
        "discover" => {
            argv.push(get("target").to_string());
            argv.push("--profile".to_string());
            argv.push(get("profile").to_string());
            if !get("output").is_empty() {
                argv.push("-o".to_string());
                argv.push(get("output").to_string());
            }
        }
        "assess" | "risk" | "enumerate" => {
            argv.push(get("input").to_string());
            if !get("output").is_empty() {
                argv.push("-o".to_string());
                argv.push(get("output").to_string());
            }
        }
        "report" => {
            argv.push(get("input").to_string());
            for (key, flag) in [
                ("inventory", "--inventory"),
                ("findings", "--findings"),
                ("risk", "--risk"),
                ("local-audit", "--local-audit"),
            ] {
                if !get(key).is_empty() {
                    argv.push(flag.to_string());
                    argv.push(get(key).to_string());
                }
            }
            argv.push("--format".to_string());
            argv.push(get("format").to_string());
            if !get("output").is_empty() {
                argv.push("-o".to_string());
                argv.push(get("output").to_string());
            }
        }
        "intel" => {
            argv.push(get("mode").to_string());
        }
        "scope" => {
            let mode = get("mode");
            argv.push(mode.to_string());
            if mode == "check" {
                if get("target").is_empty() {
                    bail!("target is required for scope check");
                }
                argv.push(get("target").to_string());
            }
        }
        "audit" => {
            argv.push("localhost".to_string());
            argv.push("--scope".to_string());
            argv.push(get("scope-file").to_string());
            argv.push("--authorize".to_string());
            argv.push(get("authorize").to_string());
            if !get("output").is_empty() {
                argv.push("-o".to_string());
                argv.push(get("output").to_string());
            }
        }
        other => bail!("unknown action {other}"),
    }
    if action.id != "audit"
        && let Some(scope) = scope
    {
        argv.push("--scope".to_string());
        argv.push(scope.display().to_string());
    }
    Ok(argv)
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Status {
    Idle,
    Running,
    Done(i32),
    Failed(String),
}

/// Spawns `syntrix <argv>` as a child process and streams its output.
pub struct Runner {
    child: Option<Child>,
    rx: Option<Receiver<String>>,
    pub lines: VecDeque<String>,
    pub status: Status,
    started: Option<Instant>,
}

impl Runner {
    pub fn new() -> Self {
        Self {
            child: None,
            rx: None,
            lines: VecDeque::new(),
            status: Status::Idle,
            started: None,
        }
    }

    pub fn is_running(&self) -> bool {
        matches!(self.status, Status::Running)
    }

    /// Seconds the current command has been running, if any.
    pub fn elapsed(&self) -> Option<f64> {
        if self.is_running() {
            self.started.map(|t| t.elapsed().as_secs_f64())
        } else {
            None
        }
    }

    pub fn start(&mut self, argv: &[String]) -> Result<()> {
        if self.is_running() {
            bail!("a command is already running");
        }
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        cmd.args(argv)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.lines.clear();
        self.push_line(format!("$ syntrix {}", argv.join(" ")));
        let mut child = cmd.spawn()?;
        let (tx, rx) = mpsc::channel();
        if let Some(out) = child.stdout.take() {
            let tx = tx.clone();
            thread::spawn(move || pump(out, tx));
        }
        if let Some(err) = child.stderr.take() {
            thread::spawn(move || pump(err, tx));
        }
        self.child = Some(child);
        self.rx = Some(rx);
        self.status = Status::Running;
        self.started = Some(Instant::now());
        Ok(())
    }

    /// Drain pending output and reap the child if it exited.
    pub fn poll(&mut self) {
        let mut batch = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(line) = rx.try_recv() {
                batch.push(line);
            }
        }
        for line in batch {
            self.push_line(line);
        }
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.status = match status.code() {
                        Some(code) => Status::Done(code),
                        None => Status::Failed("terminated by signal".to_string()),
                    };
                    self.child = None;
                }
                Ok(None) => {}
                Err(e) => {
                    self.status = Status::Failed(e.to_string());
                    self.child = None;
                }
            }
        }
    }

    /// Kill a running child (called when the dashboard quits).
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if matches!(self.status, Status::Running) {
            self.status = Status::Failed("stopped".to_string());
        }
    }

    fn push_line(&mut self, line: String) {
        // Carriage returns come from progress bars: keep only the final
        // overwrite so the line reads as it does on a real terminal.
        let clean = line
            .rsplit('\r')
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .to_string();
        self.lines.push_back(clean);
        while self.lines.len() > MAX_LINES {
            self.lines.pop_front();
        }
    }
}

fn pump<R: Read + Send + 'static>(reader: R, tx: mpsc::Sender<String>) {
    for line in BufReader::new(reader).lines() {
        match line {
            Ok(l) => {
                if tx.send(l).is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(id: &str) -> Action {
        catalog().into_iter().find(|a| a.id == id).unwrap()
    }

    #[test]
    fn scan_forwards_dashboard_scope() {
        let mut scan = action("scan");
        scan.fields
            .iter_mut()
            .find(|f| f.key == "target")
            .unwrap()
            .value = "10.0.0.1".to_string();
        let argv = build(&scan, Some(Path::new("./syntrix-scope.toml"))).unwrap();
        assert_eq!(argv[0], "scan");
        let pos = argv.iter().position(|a| a == "--scope").unwrap();
        assert_eq!(argv[pos + 1], "./syntrix-scope.toml");
        assert!(argv.contains(&"--profile".to_string()));
        assert!(!argv.contains(&"--fingerprint".to_string()));
    }

    #[test]
    fn fingerprint_switch_emits_flag_when_yes() {
        let mut scan = action("scan");
        scan.fields
            .iter_mut()
            .find(|f| f.key == "target")
            .unwrap()
            .value = "10.0.0.1".to_string();
        scan.fields
            .iter_mut()
            .find(|f| f.key == "fingerprint")
            .unwrap()
            .value = "yes".to_string();
        let argv = build(&scan, None).unwrap();
        assert!(argv.contains(&"--fingerprint".to_string()));
    }

    #[test]
    fn audit_uses_own_scope_not_dashboard_scope() {
        let mut audit = action("audit");
        audit
            .fields
            .iter_mut()
            .find(|f| f.key == "authorize")
            .unwrap()
            .value = "ENGAGEMENT-1".to_string();
        let argv = build(&audit, Some(Path::new("/dash/scope.toml"))).unwrap();
        let scopes: Vec<&String> = argv.iter().filter(|a| *a == "--scope").collect();
        assert_eq!(scopes.len(), 1);
        let pos = argv.iter().position(|a| a == "--scope").unwrap();
        assert_eq!(argv[pos + 1], "syntrix-scope.toml");
        assert!(!argv.contains(&"/dash/scope.toml".to_string()));
        assert!(argv.contains(&"ENGAGEMENT-1".to_string()));
    }

    #[test]
    fn required_fields_enforced() {
        let mut scan = action("scan");
        scan.fields
            .iter_mut()
            .find(|f| f.key == "target")
            .unwrap()
            .value
            .clear();
        assert!(build(&scan, None).is_err());
    }

    #[test]
    fn report_format_choice_validated() {
        let mut report = action("report");
        report
            .fields
            .iter_mut()
            .find(|f| f.key == "input")
            .unwrap()
            .value = "scan.json".to_string();
        report
            .fields
            .iter_mut()
            .find(|f| f.key == "format")
            .unwrap()
            .value = "xml".to_string();
        let err = build(&report, None).unwrap_err().to_string();
        assert!(err.contains("format must be one of"));
        // the default passes
        report
            .fields
            .iter_mut()
            .find(|f| f.key == "format")
            .unwrap()
            .value = "html".to_string();
        let argv = build(&report, None).unwrap();
        let pos = argv.iter().position(|a| a == "--format").unwrap();
        assert_eq!(argv[pos + 1], "html");
    }

    #[test]
    fn intel_mode_validated() {
        let mut intel = action("intel");
        intel
            .fields
            .iter_mut()
            .find(|f| f.key == "mode")
            .unwrap()
            .value = "bogus".to_string();
        assert!(build(&intel, None).is_err());
        let intel = action("intel");
        let argv = build(&intel, None).unwrap();
        assert_eq!(argv, vec!["intel".to_string(), "status".to_string()]);
    }

    #[test]
    fn scope_check_requires_target() {
        let mut scope = action("scope");
        scope
            .fields
            .iter_mut()
            .find(|f| f.key == "mode")
            .unwrap()
            .value = "check".to_string();
        scope
            .fields
            .iter_mut()
            .find(|f| f.key == "target")
            .unwrap()
            .value
            .clear();
        let err = build(&scope, None).unwrap_err().to_string();
        assert!(err.contains("scope check"));
        // show mode needs no target
        scope
            .fields
            .iter_mut()
            .find(|f| f.key == "mode")
            .unwrap()
            .value = "show".to_string();
        assert!(build(&scope, None).is_ok());
    }

    #[test]
    fn runner_retains_tail_and_strips_cr() {
        let mut runner = Runner::new();
        for i in 0..(MAX_LINES + 50) {
            runner.push_line(format!("line {i}"));
        }
        runner.push_line("10%\r50%\r100% done".to_string());
        assert_eq!(runner.lines.len(), MAX_LINES);
        assert_eq!(runner.lines.back().unwrap(), "100% done");
        assert_eq!(runner.status, Status::Idle);
    }
}
