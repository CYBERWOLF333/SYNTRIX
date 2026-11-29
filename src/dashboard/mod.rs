//! Ratatui dashboard for scoped scan progress and saved assessment reports.
//!
//! Two modes share this module: [`live`] renders a monitor for a scan that
//! is running in this process, and [`browse`] inspects a completed bundle
//! from disk. Both are full-screen TUIs built on ratatui and crossterm and
//! both require an interactive terminal.
//!
//! The browse view is split into ten panels: the eight report sections plus
//! History (saved scan bundles) and Run (launch any SYNTRIX command with
//! editable fields, streamed child output, and a customisable export
//! dialog). Catppuccin Mocha colours live in [`theme`].

mod actions;
mod theme;

use crate::cli::{BundleArgs, DashboardArgs};
use crate::document;
use crate::model::ScanReport;
use crate::progress::{Monitor, Snapshot};
use crate::report::bundle::{self, Format, Row, Section, View};
use anyhow::{Result, ensure};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    crossterm::{
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute,
        terminal::{self, EnterAlternateScreen, LeaveAlternateScreen},
    },
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Gauge, List, ListItem, Paragraph, Wrap},
};
use std::{
    fs,
    future::Future,
    io::{self, IsTerminal, Stdout},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

use actions::{Action, Kind, Runner, Status};

/// Total number of panels: eight report sections, History, Run.
const TABS: usize = 10;
/// Panel index of History.
const HISTORY_TAB: usize = 8;
/// Panel index of Run.
const RUN_TAB: usize = 9;
/// Poll interval for the browse loop (the live monitor ticks at 100 ms).
const POLL_MS: u64 = 150;

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
        let _ = execute!(
            io::stdout(),
            LeaveAlternateScreen,
            ratatui::crossterm::cursor::Show
        );
    }
}

fn open() -> Result<(Restore, Terminal<CrosstermBackend<Stdout>>)> {
    ensure!(
        io::stdin().is_terminal() && io::stdout().is_terminal(),
        "dashboard requires an interactive terminal (use report or scan for non-interactive output)"
    );
    terminal::enable_raw_mode()?;
    let restore = Restore;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;
    terminal.hide_cursor()?;
    Ok((restore, terminal))
}

fn key() -> Result<Option<KeyEvent>> {
    if event::poll(Duration::ZERO)?
        && let Event::Key(k) = event::read()?
        && k.kind != KeyEventKind::Release
    {
        return Ok(Some(k));
    }
    Ok(None)
}

fn quit(k: KeyEvent) -> bool {
    k.code == KeyCode::Char('q')
        || (k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL))
}

pub(crate) async fn live(
    scan: impl Future<Output = ScanReport>,
    monitor: &Monitor,
    cancel: &CancellationToken,
) -> Result<ScanReport> {
    let (restore, mut ui) = open()?;
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    tokio::pin!(scan);
    loop {
        tokio::select! {
            report=&mut scan=>return Ok(report),
            _=tick.tick()=>{
                let state=monitor.snapshot();
                let io=(||->Result<()> {
                    ui.draw(|f|draw_live(f,&state,cancel.is_cancelled()))?;
                    if let Some(k)=key()? && quit(k){cancel.cancel();}
                    Ok(())
                })();
                if let Err(err)=io{
                    cancel.cancel();
                    drop(ui);drop(restore);
                    tracing::warn!("dashboard unavailable; finishing partial scan: {err}");
                    return Ok(scan.await);
                }
            }
        }
    }
}

fn draw_live(frame: &mut Frame<'_>, state: &Snapshot, stopping: bool) {
    frame.render_widget(
        Block::default().style(theme::background()),
        frame.area(),
    );
    let [header, gauge, body, footer] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled("SYNTRIX  •  ", Style::default().fg(theme::BLUE).bold()),
                Span::styled(state.phase.clone(), Style::default().fg(theme::TEAL)),
            ]),
            Line::styled(
                format!(
                    "{} hosts discovered · {} open ports",
                    state.discovered, state.open
                ),
                Style::default().fg(theme::TEXT),
            ),
        ]),
        header,
    );
    let ratio = if state.total > 0 {
        (state.done as f64 / state.total as f64).min(1.0)
    } else {
        0.0
    };
    let label = if state.total > 0 {
        format!("{} / {} completed", state.done, state.total)
    } else {
        "In progress".into()
    };
    frame.render_widget(
        Gauge::default()
            .block(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::default().fg(theme::SURFACE1))
                    .title(Span::styled(
                        " Stage progress ",
                        Style::default().fg(theme::BLUE),
                    )),
            )
            .ratio(ratio)
            .label(Span::styled(
                label,
                Style::default().fg(theme::TEXT).bold(),
            ))
            .gauge_style(Style::default().fg(theme::TEAL)),
        gauge,
    );
    let [hosts, ports] =
        Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(body);
    frame.render_widget(
        List::new(
            state
                .recent_hosts
                .iter()
                .map(|h| ListItem::new(h.to_string()))
                .collect::<Vec<_>>(),
        )
        .block(pane(false, "Discovery")),
        hosts,
    );
    frame.render_widget(
        List::new(
            state
                .recent_ports
                .iter()
                .rev()
                .map(|(ip, port, transport)| ListItem::new(format!("{ip} · {port}/{transport}")))
                .collect::<Vec<_>>(),
        )
        .block(pane(false, "Recent open ports")),
        ports,
    );
    frame.render_widget(
        Paragraph::new(if stopping {
            "Cancellation requested • retaining completed evidence"
        } else {
            "q / Ctrl-C: cancel and write partial results"
        })
        .style(Style::default().fg(theme::PEACH)),
        footer,
    );
}

/// A rounded Catppuccin pane: blue border and mauve title when focused,
/// dim slate otherwise.
fn pane(focused: bool, title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(theme::border(focused))
        .title(Span::styled(format!(" {title} "), theme::pane_title(focused)))
}

/// Open a bundle and let the user explore it interactively.
///
/// The dashboard reads a bundle whose scan is complete and never touches
/// the network. `e` opens the export dialog (format from the path
/// extension), `r` reloads the bundle from disk, and the Run panel
/// launches any SYNTRIX command as a child process.
pub(crate) fn browse(
    args: &DashboardArgs,
    scope: Option<&Path>,
    view: View,
) -> Result<()> {
    let mut state = State::new(args, scope.map(Path::to_path_buf), view)?;
    let (_restore, mut terminal) = open()?;
    loop {
        state.poll();
        terminal.draw(|f| state.draw(f))?;
        if !event::poll(Duration::from_millis(POLL_MS))? {
            continue;
        }
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        if state.handle_key(k) {
            state.runner.stop();
            return Ok(());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Actions,
    Fields,
    Output,
}

enum Mode {
    Normal,
    FieldEdit {
        idx: usize,
        orig: String,
        buf: String,
        cursor: usize,
    },
    Export {
        buf: String,
        cursor: usize,
        error: Option<String>,
    },
}

#[derive(Clone, Copy)]
enum NoteKind {
    Info,
    Good,
    Bad,
}

struct State<'a> {
    args: &'a DashboardArgs,
    scope: Option<PathBuf>,
    bundle: BundleArgs,
    view: View,
    history: Vec<(PathBuf, Row)>,
    tab: usize,
    selected: usize,
    scroll: u16,
    focus: Focus,
    action_idx: usize,
    field_idx: usize,
    actions: Vec<Action>,
    mode: Mode,
    help: bool,
    runner: Runner,
    note: Option<(NoteKind, String)>,
    out_back: usize,
}

impl<'a> State<'a> {
    fn new(args: &'a DashboardArgs, scope: Option<PathBuf>, view: View) -> Result<Self> {
        let history = if let Some(dir) = &args.history_dir {
            history(dir)?
        } else {
            Vec::new()
        };
        let mut actions = actions::catalog();
        if let Some(sc) = &scope
            && let Some(audit) = actions.iter_mut().find(|a| a.id == "audit")
            && let Some(f) = audit.fields.iter_mut().find(|f| f.key == "scope-file")
        {
            f.value = sc.display().to_string();
        }
        let bundle = BundleArgs {
            scan: args.bundle.scan.clone(),
            inventory: args.bundle.inventory.clone(),
            findings: args.bundle.findings.clone(),
            risk: args.bundle.risk.clone(),
            local_audit: args.bundle.local_audit.clone(),
        };
        Ok(Self {
            args,
            scope,
            bundle,
            view,
            history,
            tab: 0,
            selected: 0,
            scroll: 0,
            focus: Focus::Actions,
            action_idx: 0,
            field_idx: 0,
            actions,
            mode: Mode::Normal,
            help: false,
            runner: Runner::new(),
            note: None,
            out_back: 0,
        })
    }

    // ------------------------------------------------------------- drawing

    fn draw(&self, frame: &mut Frame) {
        frame.render_widget(
            Block::default().style(theme::background()),
            frame.area(),
        );
        let [header, body, footer] =
            Layout::vertical([Constraint::Length(3), Constraint::Min(0), Constraint::Length(2)])
                .areas(frame.area());
        self.draw_header(frame, header);
        if self.tab == RUN_TAB {
            self.draw_run(frame, body);
        } else {
            self.draw_browser(frame, body);
        }
        self.draw_footer(frame, footer);
        if self.help {
            self.draw_help(frame);
        }
        if matches!(self.mode, Mode::Export { .. }) {
            self.draw_export(frame);
        }
    }

    fn draw_header(&self, frame: &mut Frame, area: Rect) {
        let block = pane(false, "SYNTRIX • assessment");
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(Paragraph::new(self.tab_line(inner.width)), inner);
    }

    /// Numbered panel tabs, windowed so the line always fits the width.
    fn tab_line(&self, width: u16) -> Line<'static> {
        let items: Vec<(char, &str)> = (0..TABS)
            .map(|i| {
                let digit = if i < 9 { (b'1' + i as u8) as char } else { '0' };
                (digit, tab_title(i))
            })
            .collect();
        let widths: Vec<usize> = items.iter().map(|(_, n)| n.chars().count() + 3).collect();
        let total: usize = widths.iter().sum();
        let budget = width as usize;
        let (lo, hi);
        if total <= budget {
            lo = 0;
            hi = TABS;
        } else {
            let mut start = self.tab;
            let mut end = self.tab + 1;
            let markers = |lo: usize, hi: usize| usize::from(lo > 0) + usize::from(hi < TABS);
            while start > 0
                && widths[start - 1..end].iter().sum::<usize>() + markers(start - 1, end) <= budget
            {
                start -= 1;
            }
            while end < TABS
                && widths[start..end + 1].iter().sum::<usize>() + markers(start, end + 1) <= budget
            {
                end += 1;
            }
            lo = start;
            hi = end;
        }
        let mut spans = Vec::new();
        if lo > 0 {
            spans.push(Span::styled("‹", Style::default().fg(theme::SURFACE1)));
        }
        for i in lo..hi {
            let (digit, name) = items[i];
            let text = format!(" {digit}{name} ");
            spans.push(if i == self.tab {
                Span::styled(
                    text,
                    Style::default().fg(theme::BASE).bg(theme::BLUE).bold(),
                )
            } else {
                Span::styled(text, Style::default().fg(theme::OVERLAY0))
            });
        }
        if hi < TABS {
            spans.push(Span::styled("›", Style::default().fg(theme::SURFACE1)));
        }
        Line::from(spans)
    }

    fn draw_browser(&self, frame: &mut Frame, body: Rect) {
        let rows: Vec<&Row> = if self.tab < HISTORY_TAB {
            self.view
                .rows
                .iter()
                .filter(|r| r.section == Section::ALL[self.tab])
                .collect()
        } else {
            self.history.iter().map(|(_, r)| r).collect()
        };
        let [list_area, detail_area] =
            Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)]).areas(body);
        let selected = self.selected.min(rows.len().saturating_sub(1));
        let visible = usize::from(list_area.height.saturating_sub(2)).max(1);
        let offset = selected.saturating_sub(visible.saturating_sub(1));
        let items: Vec<ListItem> = rows
            .iter()
            .enumerate()
            .skip(offset)
            .take(visible)
            .map(|(i, row)| {
                let is_sel = i == selected;
                let line = Line::from(vec![
                    Span::styled(
                        if is_sel { "▸ " } else { "  " },
                        Style::default().fg(if is_sel { theme::MAUVE } else { theme::SURFACE1 }),
                    ),
                    Span::styled(
                        row.subject.clone(),
                        Style::default().fg(if is_sel {
                            theme::TEXT
                        } else {
                            theme::SUBTEXT0
                        }),
                    ),
                    Span::styled(" — ", Style::default().fg(theme::SURFACE1)),
                    Span::styled(
                        row.result.clone(),
                        Style::default().fg(if is_sel { theme::TEAL } else { theme::OVERLAY0 }),
                    ),
                ]);
                let item = ListItem::new(line);
                if is_sel {
                    item.style(Style::default().bg(theme::SURFACE0))
                } else {
                    item
                }
            })
            .collect();
        let title = if self.tab < HISTORY_TAB {
            format!(" {} records ", rows.len())
        } else {
            format!(" {} saved scans ", rows.len())
        };
        frame.render_widget(List::new(items).block(pane(false, &title)), list_area);

        let detail = self.detail_lines(&rows, selected);
        frame.render_widget(
            Paragraph::new(detail)
                .block(pane(false, "Evidence detail"))
                .wrap(Wrap { trim: false })
                .scroll((self.scroll, 0)),
            detail_area,
        );
    }

    fn detail_lines(&self, rows: &[&Row], selected: usize) -> Vec<Line<'static>> {
        let Some(row) = rows.get(selected) else {
            let empty = if self.tab < HISTORY_TAB {
                "No recorded items in this panel."
            } else {
                "No saved scans in this directory."
            };
            return vec![Line::styled(
                empty.to_string(),
                Style::default().fg(theme::OVERLAY0),
            )];
        };
        let mut lines = Vec::new();
        push_text(
            &mut lines,
            &row.subject,
            Style::default().fg(theme::BLUE).bold(),
        );
        lines.push(Line::raw(""));
        push_text(&mut lines, &row.result, Style::default().fg(theme::TEAL));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "Evidence",
            Style::default().fg(theme::MAUVE).bold(),
        ));
        push_text(&mut lines, &row.evidence, Style::default().fg(theme::TEXT));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "Recommended action",
            Style::default().fg(theme::MAUVE).bold(),
        ));
        let action = if row.action.is_empty() {
            "—".to_string()
        } else {
            row.action.clone()
        };
        push_text(&mut lines, &action, Style::default().fg(theme::PEACH));
        if self.tab == HISTORY_TAB {
            lines.push(Line::raw(""));
            lines.push(Line::styled(
                "⏎ Enter: open this scan",
                Style::default().fg(theme::GREEN),
            ));
        }
        lines
    }

    fn draw_run(&self, frame: &mut Frame, body: Rect) {
        let [top, out_area] =
            Layout::vertical([Constraint::Percentage(62), Constraint::Percentage(38)]).areas(body);
        let [actions_area, right_area] =
            Layout::horizontal([Constraint::Percentage(36), Constraint::Percentage(64)]).areas(top);
        let [fields_area, cmd_area] =
            Layout::vertical([Constraint::Min(4), Constraint::Length(3)]).areas(right_area);

        // Action catalog.
        let items: Vec<ListItem> = self
            .actions
            .iter()
            .enumerate()
            .map(|(i, action)| {
                let focused = i == self.action_idx && self.focus == Focus::Actions;
                let line = Line::from(vec![
                    Span::styled(
                        if i == self.action_idx { "▸ " } else { "  " },
                        Style::default().fg(if i == self.action_idx {
                            theme::MAUVE
                        } else {
                            theme::SURFACE1
                        }),
                    ),
                    Span::styled(
                        action.title.to_string(),
                        Style::default().fg(if focused {
                            theme::TEXT
                        } else if i == self.action_idx {
                            theme::SUBTEXT0
                        } else {
                            theme::OVERLAY0
                        }),
                    ),
                ]);
                let item = ListItem::new(line);
                if focused {
                    item.style(Style::default().bg(theme::SURFACE0))
                } else {
                    item
                }
            })
            .collect();
        let visible = usize::from(actions_area.height.saturating_sub(2)).max(1);
        let offset = self.action_idx.saturating_sub(visible.saturating_sub(1));
        let sliced: Vec<ListItem> = items.into_iter().skip(offset).take(visible).collect();
        frame.render_widget(
            List::new(sliced).block(pane(self.focus == Focus::Actions, "Actions")),
            actions_area,
        );

        // Field editor for the selected action.
        let action = &self.actions[self.action_idx];
        let items: Vec<ListItem> = action
            .fields
            .iter()
            .enumerate()
            .map(|(i, field)| {
                let selected = i == self.field_idx;
                let focused = selected && self.focus == Focus::Fields;
                let mut spans = vec![
                    Span::styled(
                        if selected { "▸ " } else { "  " },
                        Style::default().fg(if selected { theme::MAUVE } else { theme::SURFACE1 }),
                    ),
                    Span::styled(
                        format!("{:<11}", field.label),
                        Style::default().fg(if selected {
                            theme::TEXT
                        } else {
                            theme::OVERLAY0
                        }),
                    ),
                    Span::styled(
                        if field.required { "* " } else { "  " },
                        Style::default().fg(if field.required {
                            theme::PEACH
                        } else {
                            theme::SURFACE1
                        }),
                    ),
                ];
                spans.extend(self.field_value_spans(field, i));
                let item = ListItem::new(Line::from(spans));
                if focused {
                    item.style(Style::default().bg(theme::SURFACE0))
                } else {
                    item
                }
            })
            .collect();
        let visible = usize::from(fields_area.height.saturating_sub(2)).max(1);
        let offset = self.field_idx.saturating_sub(visible.saturating_sub(1));
        let sliced: Vec<ListItem> = items.into_iter().skip(offset).take(visible).collect();
        frame.render_widget(
            List::new(sliced).block(pane(
                self.focus == Focus::Fields,
                &format!("Fields · {}", action.title),
            )),
            fields_area,
        );

        // Live command preview.
        let cmd = match actions::build(action, self.scope.as_deref()) {
            Ok(argv) => Line::styled(
                format!("$ syntrix {}", argv.join(" ")),
                Style::default().fg(theme::TEAL),
            ),
            Err(e) => Line::styled(format!("✗ {e:#}"), Style::default().fg(theme::RED)),
        };
        frame.render_widget(
            Paragraph::new(cmd).block(pane(false, "Command")),
            cmd_area,
        );

        // Streamed child output.
        let inner_h = usize::from(out_area.height.saturating_sub(2));
        let total = self.runner.lines.len();
        let end = total.saturating_sub(self.out_back);
        let start = end.saturating_sub(inner_h);
        let out_lines: Vec<Line> = if total == 0 {
            vec![Line::styled(
                "No output yet — press Enter on a field to run the command.",
                Style::default().fg(theme::OVERLAY0),
            )]
        } else {
            self.runner
                .lines
                .iter()
                .skip(start)
                .take(end.saturating_sub(start))
                .map(|l| {
                    let style = if l.starts_with("$ ") {
                        Style::default().fg(theme::GREEN)
                    } else {
                        Style::default().fg(theme::TEXT)
                    };
                    Line::styled(l.clone(), style)
                })
                .collect()
        };
        frame.render_widget(
            Paragraph::new(out_lines).block(pane(self.focus == Focus::Output, "Output")),
            out_area,
        );
    }

    fn field_value_spans(&self, field: &actions::Field, idx: usize) -> Vec<Span<'static>> {
        if let Mode::FieldEdit {
            idx: editing,
            buf,
            cursor,
            ..
        } = &self.mode
            && *editing == idx
        {
            let (before, at, after) = split_cursor(buf, *cursor);
            return vec![
                Span::styled(before.to_string(), Style::default().fg(theme::TEXT)),
                Span::styled(
                    at.map(|c| c.to_string()).unwrap_or_else(|| " ".to_string()),
                    Style::default().fg(theme::BASE).bg(theme::BLUE),
                ),
                Span::styled(after.to_string(), Style::default().fg(theme::TEXT)),
            ];
        }
        if field.value.is_empty() {
            return vec![Span::styled(
                format!("[{}]", field.placeholder),
                Style::default().fg(theme::SURFACE1).italic(),
            )];
        }
        let (color, text) = match field.kind {
            Kind::Choice => (theme::TEAL, format!("⟨{}⟩", field.value)),
            Kind::Switch if field.value == "yes" => (theme::GREEN, "yes".to_string()),
            Kind::Switch => (theme::OVERLAY0, "no".to_string()),
            Kind::Text => (theme::TEXT, field.value.clone()),
        };
        vec![Span::styled(text, Style::default().fg(color))]
    }

    fn draw_footer(&self, frame: &mut Frame, area: Rect) {
        let [line1, line2] =
            Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
        frame.render_widget(Block::default().style(Style::default().bg(theme::MANTLE)), line1);
        let (badge_text, badge_bg) = if self.help {
            (" HELP ", theme::YELLOW)
        } else {
            match &self.mode {
                Mode::Export { .. } => (" EXPORT ", theme::MAUVE),
                Mode::FieldEdit { .. } => (" INSERT ", theme::BLUE),
                Mode::Normal => (" NORMAL ", theme::GREEN),
            }
        };
        let mut spans = vec![
            Span::styled(
                badge_text,
                Style::default().fg(theme::BASE).bg(badge_bg).bold(),
            ),
            Span::styled(" │ ", Style::default().fg(theme::SURFACE1)),
        ];
        let ctx = if self.tab == RUN_TAB {
            format!(
                "{} › {}",
                self.actions[self.action_idx].title,
                match self.focus {
                    Focus::Actions => "Actions",
                    Focus::Fields => "Fields",
                    Focus::Output => "Output",
                }
            )
        } else {
            tab_title(self.tab).to_string()
        };
        spans.push(Span::styled(ctx, Style::default().fg(theme::TEXT)));
        if let Some((label, color)) = self.runner_status() {
            spans.push(Span::styled(" │ ", Style::default().fg(theme::SURFACE1)));
            spans.push(Span::styled(label, Style::default().fg(color)));
        }
        let left_w: usize = spans.iter().map(|s| s.content.chars().count()).sum();
        let right = "? help   e export   q quit";
        let pad = usize::from(line1.width).saturating_sub(left_w + right.chars().count());
        spans.push(Span::raw(" ".repeat(pad)));
        spans.push(Span::styled(right, Style::default().fg(theme::OVERLAY0)));
        frame.render_widget(Paragraph::new(Line::from(spans)), line1);

        let line = match &self.note {
            Some((kind, msg)) => Line::styled(
                msg.clone(),
                Style::default().fg(match kind {
                    NoteKind::Info => theme::BLUE,
                    NoteKind::Good => theme::GREEN,
                    NoteKind::Bad => theme::RED,
                }),
            ),
            None => Line::styled(
                self.hint().to_string(),
                Style::default().fg(theme::OVERLAY0),
            ),
        };
        frame.render_widget(Paragraph::new(line), line2);
    }

    fn runner_status(&self) -> Option<(String, Color)> {
        match &self.runner.status {
            Status::Idle => None,
            Status::Running => Some((
                format!("● running {:.1}s", self.runner.elapsed().unwrap_or(0.0)),
                theme::GREEN,
            )),
            Status::Done(0) => Some(("✔ exit 0".to_string(), theme::GREEN)),
            Status::Done(code) => Some((format!("✗ exit {code}"), theme::RED)),
            Status::Failed(msg) => Some((format!("✗ {msg}"), theme::RED)),
        }
    }

    fn hint(&self) -> &'static str {
        if self.tab == RUN_TAB {
            match self.focus {
                Focus::Actions => "j/k action · Enter drill in · i edit · o output · 1-9 panels",
                Focus::Fields => "j/k field · Enter run · i edit · Space cycle · o output · Esc back",
                Focus::Output => "j/k PgUp/PgDn scroll output · Esc back",
            }
        } else if self.tab == HISTORY_TAB {
            "j/k select · Enter open scan · PgUp/PgDn detail · e export · r reload"
        } else {
            "j/k select · PgUp/PgDn detail · e export · r reload · a Run panel · ? help"
        }
    }

    fn draw_help(&self, frame: &mut Frame) {
        let area = centered(frame.area(), 68, 13);
        frame.render_widget(Clear, area);
        let block = pane(true, "Help").style(Style::default().bg(theme::MANTLE));
        let inner = block.inner(area);
        frame.render_widget(block, area);
        const ROWS: &[(&str, &str)] = &[
            ("1-9 · 0 · Tab · ← →", "switch panels"),
            ("j k · ↑ ↓", "move selection"),
            ("PgUp · PgDn", "scroll detail / output"),
            ("Enter", "open scan (History) · run (Run)"),
            ("i", "edit the selected field"),
            ("Space", "cycle a choice / toggle yes-no"),
            ("o · Esc", "focus output · step back"),
            ("e", "export dialog (path + format)"),
            ("r · a", "reload bundle · jump to Run"),
            ("?", "close this help"),
            ("q · Ctrl-C", "quit (stops a running command)"),
        ];
        let rows: Vec<Line> = ROWS
            .iter()
            .map(|(k, d)| {
                Line::from(vec![
                    Span::styled(format!(" {:<24}", k), Style::default().fg(theme::BLUE)),
                    Span::styled(d.to_string(), Style::default().fg(theme::TEXT)),
                ])
            })
            .collect();
        frame.render_widget(Paragraph::new(rows).wrap(Wrap { trim: false }), inner);
    }

    fn draw_export(&self, frame: &mut Frame) {
        let Mode::Export { buf, cursor, error } = &self.mode else {
            return;
        };
        let area = centered(frame.area(), 64, 9);
        frame.render_widget(Clear, area);
        let block = pane(true, "Export assessment").style(Style::default().bg(theme::MANTLE));
        let inner = block.inner(area);
        frame.render_widget(block, area);

        let (before, at, after) = split_cursor(buf, *cursor);
        let mut rows = vec![Line::from(vec![
            Span::styled("Path:   ", Style::default().fg(theme::OVERLAY0)),
            Span::styled(before.to_string(), Style::default().fg(theme::TEXT)),
            Span::styled(
                at.map(|c| c.to_string()).unwrap_or_else(|| " ".to_string()),
                Style::default().fg(theme::BASE).bg(theme::BLUE),
            ),
            Span::styled(after.to_string(), Style::default().fg(theme::TEXT)),
        ])];
        let trimmed = buf.trim();
        rows.push(if trimmed.is_empty() {
            Line::styled(
                "Format: — (.json .md .csv .html)",
                Style::default().fg(theme::OVERLAY0),
            )
        } else if let Some(fmt) = format_for(trimmed) {
            let ext = Path::new(trimmed)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");
            Line::styled(
                format!("Format: {} (.{ext})", fmt_name(fmt)),
                Style::default().fg(theme::GREEN),
            )
        } else {
            Line::styled(
                "Format: unknown extension — use .json, .md, .csv or .html",
                Style::default().fg(theme::RED),
            )
        });
        rows.push(match error {
            Some(e) => Line::styled(format!("✗ {e}"), Style::default().fg(theme::RED)),
            None => Line::raw(""),
        });
        rows.push(Line::raw(""));
        rows.push(Line::styled(
            "Enter: save · Esc: cancel — files are created new, never overwritten",
            Style::default().fg(theme::OVERLAY0),
        ));
        frame.render_widget(Paragraph::new(rows), inner);
    }

    // -------------------------------------------------------------- input

    fn handle_key(&mut self, k: KeyEvent) -> bool {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return true;
        }
        if self.help {
            self.help = false;
            return false;
        }
        if matches!(self.mode, Mode::Normal) {
            return self.normal_key(k);
        }
        self.edit_key(k);
        false
    }

    fn normal_key(&mut self, k: KeyEvent) -> bool {
        match k.code {
            KeyCode::Char('q') => return true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('e') => self.open_export(),
            KeyCode::Char('r') => self.reload(),
            KeyCode::Char('a') => self.goto_tab(RUN_TAB),
            KeyCode::Char('i') => self.start_edit(),
            KeyCode::Char(' ') => self.cycle_choice(),
            KeyCode::Char('o') => {
                if self.tab == RUN_TAB {
                    self.focus = Focus::Output;
                }
            }
            KeyCode::Char(c @ '0'..='9') => {
                let idx = if c == '0' {
                    9
                } else {
                    (c as u8 - b'1') as usize
                };
                self.goto_tab(idx);
            }
            KeyCode::Tab => self.goto_tab((self.tab + 1) % TABS),
            KeyCode::BackTab => self.goto_tab((self.tab + TABS - 1) % TABS),
            KeyCode::Right => self.goto_tab((self.tab + 1) % TABS),
            KeyCode::Left => self.goto_tab((self.tab + TABS - 1) % TABS),
            KeyCode::Down | KeyCode::Char('j') => self.move_sel(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_sel(-1),
            KeyCode::PageDown => self.page(1),
            KeyCode::PageUp => self.page(-1),
            KeyCode::Enter => self.enter(),
            KeyCode::Esc => {
                if self.tab == RUN_TAB {
                    match self.focus {
                        Focus::Output => self.focus = Focus::Fields,
                        Focus::Fields => self.focus = Focus::Actions,
                        Focus::Actions => {}
                    }
                }
            }
            _ => {}
        }
        false
    }

    fn edit_key(&mut self, k: KeyEvent) {
        match k.code {
            KeyCode::Char(c)
                if !k.modifiers.contains(KeyModifiers::CONTROL)
                    && !k.modifiers.contains(KeyModifiers::ALT) =>
            {
                self.insert_char(c);
            }
            KeyCode::Backspace => self.backspace(),
            KeyCode::Delete => self.delete_char(),
            KeyCode::Left => self.cursor_move(-1),
            KeyCode::Right => self.cursor_move(1),
            KeyCode::Home => self.cursor_set(0),
            KeyCode::End => self.cursor_end(),
            KeyCode::Enter => self.confirm_edit(),
            KeyCode::Esc => self.cancel_edit(),
            _ => {}
        }
    }

    fn insert_char(&mut self, c: char) {
        match &mut self.mode {
            Mode::FieldEdit { buf, cursor, .. } => {
                let byte = byte_at(buf, *cursor);
                buf.insert(byte, c);
                *cursor += 1;
            }
            Mode::Export { buf, cursor, error } => {
                let byte = byte_at(buf, *cursor);
                buf.insert(byte, c);
                *cursor += 1;
                *error = None;
            }
            Mode::Normal => {}
        }
    }

    fn backspace(&mut self) {
        let (buf, cursor) = match &mut self.mode {
            Mode::FieldEdit { buf, cursor, .. } => (buf, cursor),
            Mode::Export { buf, cursor, .. } => (buf, cursor),
            Mode::Normal => return,
        };
        if *cursor > 0 {
            let byte = byte_at(buf, *cursor - 1);
            buf.remove(byte);
            *cursor -= 1;
        }
    }

    fn delete_char(&mut self) {
        let (buf, cursor) = match &mut self.mode {
            Mode::FieldEdit { buf, cursor, .. } => (buf, cursor),
            Mode::Export { buf, cursor, .. } => (buf, cursor),
            Mode::Normal => return,
        };
        let byte = byte_at(buf, *cursor);
        if byte < buf.len() {
            buf.remove(byte);
        }
    }

    fn cursor_move(&mut self, delta: i32) {
        let (buf, cursor) = match &mut self.mode {
            Mode::FieldEdit { buf, cursor, .. } => (buf, cursor),
            Mode::Export { buf, cursor, .. } => (buf, cursor),
            Mode::Normal => return,
        };
        let len = buf.chars().count() as i32;
        *cursor = (*cursor as i32 + delta).clamp(0, len) as usize;
    }

    fn cursor_set(&mut self, pos: usize) {
        match &mut self.mode {
            Mode::FieldEdit { cursor, .. } | Mode::Export { cursor, .. } => *cursor = pos,
            Mode::Normal => {}
        }
    }

    fn cursor_end(&mut self) {
        let len = match &self.mode {
            Mode::FieldEdit { buf, .. } | Mode::Export { buf, .. } => buf.chars().count(),
            Mode::Normal => return,
        };
        self.cursor_set(len);
    }

    fn confirm_edit(&mut self) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        match mode {
            Mode::FieldEdit { idx, buf, .. } => {
                if let Some(action) = self.actions.get_mut(self.action_idx)
                    && let Some(field) = action.fields.get_mut(idx)
                {
                    field.value = buf;
                }
            }
            Mode::Export { buf, .. } => {
                let cursor = buf.chars().count();
                self.mode = Mode::Export {
                    buf,
                    cursor,
                    error: None,
                };
                self.export_save();
            }
            Mode::Normal => {}
        }
    }

    fn cancel_edit(&mut self) {
        let mode = std::mem::replace(&mut self.mode, Mode::Normal);
        match mode {
            Mode::FieldEdit { idx, orig, .. } => {
                if let Some(action) = self.actions.get_mut(self.action_idx)
                    && let Some(field) = action.fields.get_mut(idx)
                {
                    field.value = orig;
                }
            }
            Mode::Export { .. } => {}
            Mode::Normal => {}
        }
    }

    fn start_edit(&mut self) {
        if self.tab != RUN_TAB {
            return;
        }
        if self.focus == Focus::Actions {
            self.focus = Focus::Fields;
        }
        if self.focus != Focus::Fields {
            return;
        }
        let idx = self.field_idx;
        let Some(action) = self.actions.get(self.action_idx) else {
            return;
        };
        let Some(field) = action.fields.get(idx) else {
            return;
        };
        let orig = field.value.clone();
        let cursor = orig.chars().count();
        self.note = None;
        self.mode = Mode::FieldEdit {
            idx,
            buf: orig.clone(),
            orig,
            cursor,
        };
    }

    fn cycle_choice(&mut self) {
        if self.tab != RUN_TAB || self.focus != Focus::Fields {
            return;
        }
        let Some(action) = self.actions.get_mut(self.action_idx) else {
            return;
        };
        let Some(field) = action.fields.get_mut(self.field_idx) else {
            return;
        };
        if field.choices.is_empty() {
            return;
        }
        let idx = field
            .choices
            .iter()
            .position(|c| *c == field.value)
            .unwrap_or(0);
        field.value = field.choices[(idx + 1) % field.choices.len()].to_string();
        self.note = None;
    }

    fn move_sel(&mut self, delta: i32) {
        if self.tab == RUN_TAB {
            match self.focus {
                Focus::Actions => {
                    let n = self.actions.len() as i32;
                    let next = (self.action_idx as i32 + delta).clamp(0, n - 1) as usize;
                    if next != self.action_idx {
                        self.action_idx = next;
                        self.field_idx = 0;
                    }
                }
                Focus::Fields => {
                    let n = self.actions[self.action_idx].fields.len() as i32;
                    self.field_idx = (self.field_idx as i32 + delta).clamp(0, n - 1) as usize;
                }
                Focus::Output => {
                    let max = self.runner.lines.len().saturating_sub(1);
                    if delta > 0 {
                        self.out_back = self.out_back.saturating_sub(1);
                    } else {
                        self.out_back = (self.out_back + 1).min(max);
                    }
                }
            }
        } else {
            let n = if self.tab < HISTORY_TAB {
                self.view
                    .rows
                    .iter()
                    .filter(|r| r.section == Section::ALL[self.tab])
                    .count()
            } else {
                self.history.len()
            };
            if n > 0 {
                self.selected = (self.selected as i32 + delta).clamp(0, n as i32 - 1) as usize;
            }
            self.scroll = 0;
        }
    }

    fn page(&mut self, dir: i32) {
        if self.tab == RUN_TAB {
            let max = self.runner.lines.len().saturating_sub(1);
            if dir > 0 {
                self.out_back = self.out_back.saturating_sub(4);
            } else {
                self.out_back = (self.out_back + 4).min(max);
            }
        } else if dir > 0 {
            self.scroll = self.scroll.saturating_add(4);
        } else {
            self.scroll = self.scroll.saturating_sub(4);
        }
    }

    fn enter(&mut self) {
        if self.tab == HISTORY_TAB {
            self.open_history();
            return;
        }
        if self.tab != RUN_TAB {
            return;
        }
        match self.focus {
            Focus::Actions => self.focus = Focus::Fields,
            Focus::Fields => self.run_action(),
            Focus::Output => {}
        }
    }

    fn goto_tab(&mut self, idx: usize) {
        if idx >= TABS {
            return;
        }
        if idx != self.tab {
            self.tab = idx;
            self.selected = 0;
            self.scroll = 0;
            self.note = None;
        }
    }

    // ------------------------------------------------------------ actions

    fn run_action(&mut self) {
        let built = actions::build(&self.actions[self.action_idx], self.scope.as_deref());
        match built {
            Ok(argv) => match self.runner.start(&argv) {
                Ok(()) => {
                    self.out_back = 0;
                    self.focus = Focus::Output;
                    self.note = Some((
                        NoteKind::Info,
                        format!("running syntrix {}", argv.join(" ")),
                    ));
                }
                Err(e) => self.note = Some((NoteKind::Bad, format!("spawn failed: {e:#}"))),
            },
            Err(e) => self.note = Some((NoteKind::Bad, format!("{e:#}"))),
        }
    }

    fn reload(&mut self) {
        match bundle::load(&self.bundle) {
            Ok(view) => {
                self.view = view;
                self.selected = 0;
                self.scroll = 0;
                if let Some(dir) = &self.args.history_dir
                    && let Ok(rows) = history(dir)
                {
                    self.history = rows;
                }
                self.note = Some((NoteKind::Good, "bundle reloaded".to_string()));
            }
            Err(e) => self.note = Some((NoteKind::Bad, format!("reload failed: {e:#}"))),
        }
    }

    fn open_history(&mut self) {
        let Some(path) = self.history.get(self.selected).map(|(p, _)| p.clone()) else {
            return;
        };
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let next = BundleArgs {
            scan: path,
            inventory: None,
            findings: None,
            risk: None,
            local_audit: None,
        };
        match bundle::load(&next) {
            Ok(view) => {
                self.bundle = next;
                self.view = view;
                self.goto_tab(0);
                self.note = Some((NoteKind::Good, format!("opened {name}")));
            }
            Err(e) => {
                self.note = Some((NoteKind::Bad, format!("open failed: {e:#}")));
            }
        }
    }

    fn open_export(&mut self) {
        let prefill = self
            .args
            .export
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "report.html".to_string());
        let cursor = prefill.chars().count();
        self.note = None;
        self.mode = Mode::Export {
            buf: prefill,
            cursor,
            error: None,
        };
    }

    fn export_save(&mut self) {
        let raw = match &self.mode {
            Mode::Export { buf, .. } => buf.trim().to_string(),
            Mode::Normal | Mode::FieldEdit { .. } => return,
        };
        let fmt = format_for(&raw);
        let result: Result<(), String> = if raw.is_empty() {
            Err("path is required".to_string())
        } else if let Some(fmt) = fmt {
            let path = Path::new(&raw);
            let dir = match path.parent() {
                Some(p) if !p.as_os_str().is_empty() => {
                    fs::create_dir_all(p).map_err(|e| e.to_string())
                }
                _ => Ok(()),
            };
            dir.and_then(|()| {
                document::output(Some(path), |out| bundle::write(out, &self.view, fmt))
                    .map_err(|e| format!("{e:#}"))
            })
        } else {
            Err("unknown extension — use .json, .md, .csv or .html".to_string())
        };
        match result {
            Ok(()) => {
                self.mode = Mode::Normal;
                self.note = Some((
                    NoteKind::Good,
                    format!("saved {raw} ({})", fmt_name(fmt.unwrap())),
                ));
            }
            Err(e) => {
                if let Mode::Export { error, .. } = &mut self.mode {
                    *error = Some(e);
                }
            }
        }
    }

    fn poll(&mut self) {
        let before = self.runner.lines.len();
        self.runner.poll();
        let added = self.runner.lines.len().saturating_sub(before);
        if self.out_back > 0 && added > 0 {
            self.out_back = (self.out_back + added).min(self.runner.lines.len().saturating_sub(1));
        }
    }
}

fn tab_title(i: usize) -> &'static str {
    match i {
        i if i < Section::ALL.len() => Section::ALL[i].name(),
        HISTORY_TAB => "History",
        RUN_TAB => "Run",
        _ => "?",
    }
}

fn push_text(lines: &mut Vec<Line<'static>>, text: &str, style: Style) {
    for part in text.split('\n') {
        lines.push(Line::styled(part.to_string(), style));
    }
}

fn split_cursor(s: &str, cursor: usize) -> (&str, Option<char>, &str) {
    let idx = s
        .char_indices()
        .nth(cursor)
        .map(|(i, _)| i)
        .unwrap_or(s.len());
    let rest = &s[idx..];
    match rest.chars().next() {
        Some(c) => (&s[..idx], Some(c), &rest[c.len_utf8()..]),
        None => (&s[..idx], None, ""),
    }
}

fn byte_at(s: &str, char_pos: usize) -> usize {
    s.char_indices()
        .nth(char_pos)
        .map(|(i, _)| i)
        .unwrap_or(s.len())
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

/// Infer the report format from the export path extension.
fn format_for(path: &str) -> Option<Format> {
    match Path::new(path)
        .extension()?
        .to_str()?
        .to_ascii_lowercase()
        .as_str()
    {
        "json" => Some(Format::Json),
        "md" | "markdown" => Some(Format::Markdown),
        "csv" => Some(Format::Csv),
        "html" | "htm" => Some(Format::Html),
        _ => None,
    }
}

fn fmt_name(f: Format) -> &'static str {
    match f {
        Format::Json => "json",
        Format::Csv => "csv",
        Format::Markdown => "markdown",
        Format::Html => "html",
    }
}

/// Read recent scan bundles for the History panel.
///
/// History is a best-effort inspection of a directory of scan JSON files,
/// never a source of new work: files are validated before display and no
/// network call is made. Each row carries its path so the user can open it;
/// only the redacted file name is stored on the row itself.
fn history(dir: &Path) -> Result<Vec<(PathBuf, Row)>> {
    let redactor = bundle::Redactor::new();
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)?.take(128).flatten() {
        if entry.file_type().is_err()
            || !entry.file_type()?.is_file()
            || entry.path().extension().is_none_or(|e| e != "json")
        {
            continue;
        }
        if let Ok(scan) = document::read_json::<ScanReport>(&entry.path(), 1024 * 1024)
            && scan.tool == "syntrix"
        {
            found.push((
                scan.started_at,
                (
                    entry.path(),
                    Row {
                        section: Section::Overview,
                        subject: redactor.text(&entry.file_name().to_string_lossy(), 160),
                        result: if scan.completed {
                            "Complete"
                        } else {
                            "Partial"
                        }
                        .into(),
                        evidence: format!(
                            "{} · {} · {} hosts · {} open ports",
                            scan.started_at,
                            scan.id,
                            scan.stats.hosts_targeted,
                            scan.stats.ports_open
                        ),
                        action: "Press Enter to open this scan.".into(),
                    },
                ),
            ));
        }
    }
    found.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    Ok(found.into_iter().map(|(_, row)| row).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::backend::TestBackend;
    use uuid::Uuid;

    #[test]
    fn render_live_on_test_terminal() {
        let mut terminal = Terminal::new(ratatui::backend::TestBackend::new(92, 18)).unwrap();
        let monitor = Monitor::new();
        monitor.phase("TCP scan", 10);
        monitor.discovered(1, &["127.0.0.1".parse().unwrap()]);
        terminal
            .draw(|f| draw_live(f, &monitor.snapshot(), false))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let text: String = buffer.content().iter().map(|c| c.symbol()).collect();
        assert!(
            text.contains("TCP scan")
                && text.contains("127.0.0.1")
                && text.contains("0 / 10 completed")
        );
    }

    #[test]
    fn render_browse_on_test_terminal() {
        let args = DashboardArgs {
            bundle: BundleArgs {
                scan: "scan.json".into(),
                inventory: None,
                findings: None,
                risk: None,
                local_audit: None,
            },
            history_dir: None,
            export: None,
        };
        let view = View {
            schema_version: 1,
            scan_id: Uuid::nil(),
            start: chrono::Utc::now(),
            finish: None,
            completed: true,
            rows: vec![Row {
                section: Section::Overview,
                subject: "127.0.0.1".to_string(),
                result: "up".to_string(),
                evidence: "tcp/22 open".to_string(),
                action: "none".to_string(),
            }],
        };
        let mut state = State::new(&args, None, view).unwrap();
        state.actions[0].fields[0].value = "127.0.0.1".to_string();
        let mut terminal = Terminal::new(TestBackend::new(140, 30)).unwrap();

        terminal.draw(|f| state.draw(f)).unwrap();
        let buf = terminal.backend().buffer();
        // Rounded corner and Catppuccin base background.
        assert_eq!(buf.get(0, 0).symbol(), "╭");
        assert_eq!(buf.get(0, 0).bg, Color::Rgb(30, 30, 46));
        let text: String = buf.content().iter().map(|c| c.symbol()).collect();
        assert!(text.contains("Overview"), "{text}");
        assert!(text.contains("NORMAL"), "{text}");
        assert!(text.contains("127.0.0.1"), "{text}");

        // Jump to the Run panel.
        state.goto_tab(RUN_TAB);
        terminal.draw(|f| state.draw(f)).unwrap();
        let text: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();
        assert!(text.contains("Scan targets"), "{text}");
        assert!(text.contains("Fields"), "{text}");
        assert!(text.contains("$ syntrix scan"), "{text}");
    }

    #[test]
    fn export_format_from_extension() {
        assert!(matches!(format_for("a.json"), Some(Format::Json)));
        assert!(matches!(format_for("a.md"), Some(Format::Markdown)));
        assert!(matches!(format_for("a.markdown"), Some(Format::Markdown)));
        assert!(matches!(format_for("a.csv"), Some(Format::Csv)));
        assert!(matches!(format_for("a.html"), Some(Format::Html)));
        assert!(matches!(format_for("a.htm"), Some(Format::Html)));
        assert!(format_for("a.txt").is_none());
        assert!(format_for("noext").is_none());
    }
}
