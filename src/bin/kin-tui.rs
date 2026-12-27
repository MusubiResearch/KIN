use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::{
    prelude::*,
    widgets::{Block, Paragraph, Wrap},
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, IsTerminal, Write},
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::Duration,
};

#[derive(Default)]
struct Thread {
    log: String,
    draft: String,
    unread: bool,
    loaded: bool,
    offset: u16,
    status: String,
}

#[derive(Default)]
struct App {
    threads: BTreeMap<String, Thread>,
    current: String,
    model: String,
    palette: Option<String>,
    selected: usize,
    busy: Option<String>,
    review: Option<Value>,
    saved: bool,
    readonly: bool,
    confirmation: String,
    visible: bool,
    guard: String,
    warning: bool,
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            *c == '\n'
                || (!c.is_control()
                    && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        })
        .collect()
}

impl App {
    fn switch(&mut self, name: String) {
        self.threads.entry(name.clone()).or_default().unread = false;
        self.current = name;
        self.palette = None;
    }
    fn options(&self) -> Vec<String> {
        let q = self.palette.as_deref().unwrap_or("").to_lowercase();
        let mut items: Vec<_> = self
            .threads
            .keys()
            .cloned()
            .chain(
                [
                    "/status",
                    "/files",
                    "/diff",
                    "/test",
                    "/alerts",
                    "/incidents",
                    "/security",
                    "/screen",
                    "/investigate",
                    "/jobs",
                    "/notes",
                    "/audit",
                    "/revoke",
                    "/renew",
                    "/skills",
                    "/recall",
                    "/suggest",
                    "/solve",
                    "/learn",
                    "/plan",
                    "/step",
                    "/resume",
                    "/cancel",
                    "/quit",
                ]
                .map(String::from),
            )
            .filter(|item| item.to_lowercase().contains(&q))
            .collect();
        if !q.is_empty()
            && q.len() <= 40
            && q.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
            && !self.threads.contains_key(&q)
        {
            items.push(format!("New thread: {q}"));
        }
        items
    }
    fn update(&mut self, v: Value) {
        if let Some(monitor) = v["guard"]["monitor"].as_str() {
            let count = v["guard"]["open"].as_u64().unwrap_or(0);
            let watched = v["guard"]["watched"].as_u64().unwrap_or(0);
            let urgent = v["guard"]["urgent"].as_u64().unwrap_or(0);
            self.warning = count > 0 || monitor != "recent heartbeat";
            self.guard = match monitor {
                "unconfigured" => "Guard off".into(),
                "recent heartbeat" if urgent > 0 => format!("Guard {urgent} urgent · /incidents"),
                "recent heartbeat" if count == 0 => format!("Guard {watched} watched"),
                "recent heartbeat" => format!("Guard {count} open"),
                _ => format!("Guard stale · {count} open"),
            };
            return;
        }
        if let Some(names) = v["names"].as_array() {
            for name in names.iter().filter_map(Value::as_str) {
                self.threads.entry(name.into()).or_default();
            }
        }
        if let Some(m) = v["ready"].as_str() {
            self.model = m.into();
            return;
        }
        if v["review"].is_string() {
            self.review = Some(v);
            self.confirmation.clear();
            self.palette = None;
            return;
        }
        let Some(name) = v["thread"].as_str() else {
            return;
        };
        let t = self.threads.entry(name.into()).or_default();
        if let Some(progress) = v["progress"].as_str() {
            t.status = clean(progress);
            t.offset = 0;
            return;
        }
        t.loaded = true;
        t.unread = name != self.current;
        if let Some(history) = v["history"].as_array() {
            t.log.clear();
            for turn in history {
                if let (Some(q), Some(a)) = (turn[0].as_str(), turn[1].as_str()) {
                    t.log
                        .push_str(&format!("You   {}\nKin   {}\n\n", clean(q), clean(a)));
                }
            }
        }
        let reply = v["reply"].as_str().unwrap_or("");
        t.status = if !reply.is_empty() && !t.log.ends_with(&format!("Kin   {}\n\n", clean(reply)))
        {
            clean(reply)
        } else {
            String::new()
        };
        if let Some(hint) = v["suggestion"]["text"]
            .as_str()
            .filter(|_| v["active"] == true)
        {
            t.status
                .push_str(&format!("\nSaved skill · {}", clean(hint)));
        }
        if v["active"] == false {
            t.status.push_str("\nSession inactive · /renew to continue");
        }
        t.offset = 0;
        self.busy = None;
    }
    fn submit(&mut self, pipe: &mut impl Write, prompt: String) -> io::Result<()> {
        if self.busy.is_some() || self.model.is_empty() {
            if !prompt.is_empty() {
                self.threads.get_mut(&self.current).unwrap().status =
                    "Busy. Command not sent. Ctrl-C closes all threads.".into();
            }
            return Ok(());
        }
        if !prompt.is_empty() {
            self.threads.get_mut(&self.current).unwrap().status =
                format!("You   {}", clean(&prompt));
        }
        writeln!(pipe, "{}", json!({"thread":self.current,"prompt":prompt}))?;
        self.busy = Some(self.current.clone());
        Ok(())
    }
    fn render(&mut self, f: &mut Frame) {
        let teal = Color::Rgb(110, 225, 207);
        let [head, mid, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(3),
        ])
        .areas(f.area());
        let state = if self.model.is_empty() {
            "Loading sandbox".into()
        } else if let Some(name) = &self.busy {
            format!("Working · {name}")
        } else {
            self.model.clone()
        };
        let storage = if self.saved {
            "LOCAL HISTORY"
        } else {
            "TEMPORARY"
        };
        f.render_widget(
            Paragraph::new(format!(
                " K I N   /   {}   ·   {storage}   ·   {}   ·   {state}",
                self.guard,
                if self.readonly {
                    "READ ONLY"
                } else {
                    "REVIEW ON"
                }
            ))
            .fg(if self.warning { Color::Yellow } else { teal })
            .bold(),
            head,
        );
        let [side, chat] = Layout::horizontal([
            Constraint::Length(if mid.width > 65 { 21 } else { 0 }),
            Constraint::Min(1),
        ])
        .areas(mid);
        let rows: Vec<_> = self
            .threads
            .iter()
            .map(|(n, t)| {
                if n == &self.current {
                    Line::from(format!(" ▍ {n}")).fg(teal).bold()
                } else {
                    Line::from(format!(" {} {n}", if t.unread { "•" } else { " " }))
                }
            })
            .collect();
        let pos = self
            .threads
            .keys()
            .position(|n| n == &self.current)
            .unwrap_or(0);
        f.render_widget(
            Paragraph::new(rows)
                .scroll(((pos + 3).saturating_sub(side.height as usize) as u16, 0))
                .block(Block::bordered().title(" Threads ")),
            side,
        );
        let t = &self.threads[&self.current];
        let (title, body, input) = if let Some(v) = &self.review {
            (
                format!(" SAVE ONCE · {} ", v["thread"]),
                format!(
                    "{} note · 60 seconds\n\n{}\n\nType SAVE and press Enter. Esc denies.",
                    if self.saved {
                        "Persistent"
                    } else {
                        "Temporary"
                    },
                    v["review"]
                ),
                self.confirmation.clone(),
            )
        } else if let Some(q) = &self.palette {
            let choices = self
                .options()
                .iter()
                .enumerate()
                .map(|(i, x)| format!("{} {x}", if i == self.selected { "▸" } else { " " }))
                .collect::<Vec<_>>()
                .join("\n");
            (
                " Search commands and threads ".to_string(),
                choices,
                q.clone(),
            )
        } else {
            let text = if t.log.is_empty() && t.status.is_empty() {
                "Ask Kin a question or press Ctrl-P to open a thread.".into()
            } else {
                format!("{}{}", t.log, t.status)
            };
            (format!(" {} ", self.current), text, t.draft.clone())
        };
        let p = Paragraph::new(body)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(title));
        self.visible = chat.width >= 48 && p.line_count(chat.width) <= chat.height as usize;
        if self.review.is_some() && !self.visible {
            f.render_widget(
                Paragraph::new("Enlarge terminal to review. Esc denies.").fg(Color::Yellow),
                chat,
            );
            return;
        }
        let start = if self.review.is_some() {
            0
        } else if self.palette.is_some() {
            (self.selected + 3).saturating_sub(chat.height as usize)
        } else {
            p.line_count(chat.width)
                .saturating_sub(chat.height as usize + t.offset as usize)
        };
        f.render_widget(p.scroll((start.min(65535) as u16, 0)), chat);
        let width = foot.width.saturating_sub(5) as usize;
        let tail = input
            .chars()
            .skip(input.chars().count().saturating_sub(width))
            .collect::<String>();
        f.render_widget(
            Paragraph::new(format!("› {tail}▏")).fg(teal).block(
                Block::bordered().title(" Ctrl-P commands · PgUp/Dn history · Ctrl-C exit "),
            ),
            foot,
        );
    }
}

fn run(pipe: &mut impl Write, rx: mpsc::Receiver<Value>, mut app: App) -> io::Result<()> {
    app.switch("main".into());
    let mut terminal = ratatui::init();
    loop {
        while let Ok(v) = rx.try_recv() {
            if v.is_null() {
                return Err(io::Error::other(
                    "KIN backend stopped. Check the model and sandbox.",
                ));
            }
            app.update(v);
        }
        if !app.threads[&app.current].loaded {
            app.submit(pipe, String::new())?;
        }
        terminal.draw(|f| app.render(f))?;
        if !event::poll(Duration::from_millis(80))? {
            continue;
        }
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.kind != KeyEventKind::Press {
            continue;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        if ctrl && k.code == KeyCode::Char('c') {
            break;
        }
        if let Some(review) = &app.review {
            match k.code {
                KeyCode::Char(c) if app.confirmation.len() < 5 && c.is_ascii_alphabetic() => {
                    app.confirmation.push(c)
                }
                KeyCode::Backspace => {
                    app.confirmation.pop();
                }
                KeyCode::Esc | KeyCode::Enter => {
                    let fits = app.visible;
                    let yes = k.code == KeyCode::Enter && app.confirmation == "SAVE" && fits;
                    writeln!(
                        pipe,
                        "{}",
                        if yes {
                            json!({"approve":review["nonce"]})
                        } else {
                            json!({"deny":true})
                        }
                    )?;
                    app.review = None;
                }
                _ => {}
            }
            continue;
        }
        if ctrl && k.code == KeyCode::Char('p') {
            app.palette = Some(String::new());
            app.selected = 0;
            continue;
        }
        if app.palette.is_some() {
            match k.code {
                KeyCode::Esc => app.palette = None,
                KeyCode::Char(c) if !ctrl => {
                    app.palette.as_mut().unwrap().push(c);
                    app.selected = 0;
                }
                KeyCode::Backspace => {
                    app.palette.as_mut().unwrap().pop();
                    app.selected = 0;
                }
                KeyCode::Down => {
                    app.selected = (app.selected + 1).min(app.options().len().saturating_sub(1))
                }
                KeyCode::Up => app.selected = app.selected.saturating_sub(1),
                KeyCode::Enter => {
                    if let Some(choice) = app.options().get(app.selected) {
                        if choice == "/quit" {
                            break;
                        }
                        if choice == "/cancel" {
                            app.threads.get_mut(&app.current).unwrap().draft = choice.clone();
                            app.palette = None;
                        } else if choice.starts_with('/') {
                            app.submit(pipe, choice.clone())?;
                            app.palette = None;
                        } else {
                            app.switch(choice.trim_start_matches("New thread: ").into());
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let t = app.threads.get_mut(&app.current).unwrap();
        match k.code {
            KeyCode::Char(c) if !ctrl && !c.is_control() && t.draft.len() < 2048 => t.draft.push(c),
            KeyCode::Backspace => {
                t.draft.pop();
            }
            KeyCode::PageUp => t.offset = t.offset.saturating_add(8),
            KeyCode::PageDown => t.offset = t.offset.saturating_sub(8),
            KeyCode::Enter if t.draft == "/quit" => break,
            KeyCode::Enter
                if app.busy.is_none() && !app.model.is_empty() && !t.draft.trim().is_empty() =>
            {
                let prompt = std::mem::take(&mut t.draft);
                app.submit(pipe, prompt)?;
            }
            _ => {}
        }
    }
    Ok(())
}

fn main() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other("Use an interactive terminal"));
    }
    let mut app = App::default();
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--persist" => app.saved = true,
            "--read-only" => app.readonly = true,
            s if s.starts_with("--workspace=")
                || s == "--allow-edits"
                || s == "--allow-tests"
                || s == "--semantic"
                || s.starts_with("--report=")
                || s.starts_with("--skill=") => {}
            _ => {
                return Err(io::Error::other(
                    "Use --persist, --semantic, --read-only, --skill=/path or --report=id=/path",
                ))
            }
        }
    }
    let root = std::env::current_exe()?
        .parent()
        .unwrap()
        .join("../..")
        .canonicalize()?;
    let mut child = Command::new("/usr/bin/python3")
        .current_dir(root)
        .args(["-ESB", "console.py"])
        .args(std::env::args().skip(1))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take().unwrap();
    let out = child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in io::BufReader::new(out).lines().map_while(Result::ok) {
            let Ok(v) = serde_json::from_str(&line) else {
                break;
            };
            if tx.send(v).is_err() {
                return;
            }
        }
        let _ = tx.send(Value::Null);
    });
    let result = run(&mut pipe, rx, app);
    ratatui::restore();
    drop(pipe);
    for _ in 0..20 {
        if child.try_wait()?.is_some() {
            return result;
        }
        thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    child.wait()?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_hint_is_transient_and_thread_local() {
        let mut app = App::default();
        app.switch("main".into());
        app.switch("other".into());
        app.update(json!({"thread":"main","history":[["question","answer"]],"reply":"answer","active":true,"suggestion":{"text":"/skill metrics"}}));
        assert!(app.threads["main"].status.contains("/skill metrics"));
        assert!(!app.threads["main"].log.contains("metrics"));
        assert!(app.threads["other"].status.is_empty());
        app.update(json!({"thread":"main","active":false,"suggestion":{"text":"/skill metrics"}}));
        assert!(!app.threads["main"].status.contains("metrics"));
    }

    #[test]
    fn late_reply_stays_in_original_thread() {
        let mut app = App::default();
        app.switch("main".into());
        app.palette = Some("research".into());
        assert_eq!(app.options(), ["New thread: research"]);
        app.switch("research".into());
        app.update(
            json!({"thread":"main","history":[["question","late reply"]],"reply":"late reply"}),
        );
        assert!(app.threads["main"].unread);
        assert!(app.threads["research"].log.is_empty());
        app.switch("main".into());
        assert!(!app.threads["main"].unread);
        assert_eq!(app.threads["main"].log.matches("late reply").count(), 1);
        app.palette = Some("aud".into());
        assert_eq!(app.options(), ["/audit", "New thread: aud"]);
    }

    #[test]
    fn urgent_guard_does_not_replace_chat() {
        let mut app = App::default();
        app.switch("main".into());
        app.busy = Some("main".into());
        app.update(json!({"guard":{"monitor":"recent heartbeat","open":2,"urgent":1,"watched":3}}));
        assert!(app.warning && app.guard.contains("1 urgent"));
        assert_eq!(app.busy.as_deref(), Some("main"));
    }

    #[test]
    fn stale_guard_is_visible_during_chat() {
        let mut app = App::default();
        app.switch("main".into());
        app.busy = Some("main".into());
        app.update(json!({"guard":{"monitor":"no recent heartbeat","open":1,"watched":2}}));
        assert!(app.warning && app.guard.contains("stale"));
        app.update(json!({"guard":{"monitor":"recent heartbeat","open":0,"watched":2}}));
        assert!(!app.warning);
        assert_eq!(app.busy.as_deref(), Some("main"));
    }
    #[test]
    fn progress_does_not_end_active_turn() {
        let mut app = App::default();
        app.switch("main".into());
        app.busy = Some("main".into());
        app.update(json!({"thread":"main","progress":"step 1 of 2"}));
        assert_eq!(app.busy.as_deref(), Some("main"));
        assert_eq!(app.threads["main"].status, "step 1 of 2");
        assert!(!app.threads["main"].unread);
    }
    #[test]
    fn review_requires_visible_contents() {
        let mut app = App::default();
        app.switch("main".into());
        app.update(json!({"thread":"main","review":"x".repeat(512),"nonce":"abc"}));
        for (w, h, expected) in [(40, 10, false), (100, 32, true)] {
            let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(w, h)).unwrap();
            terminal.draw(|f| app.render(f)).unwrap();
            assert_eq!(app.visible, expected);
        }
    }
}
