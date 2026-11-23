//! Ratatui dashboard for scoped scan progress and saved assessment reports.

use crate::cli::DashboardArgs;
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
    layout::{Constraint, Layout},
    style::{Color, Style, Stylize},
    text::Line,
    widgets::{Block, Gauge, List, ListItem, Paragraph, Tabs, Wrap},
};
use std::{
    fs,
    future::Future,
    io::{self, IsTerminal, Stdout},
    time::Duration,
};
use tokio_util::sync::CancellationToken;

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
    let [header, gauge, body, footer] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(frame.area());
    frame.render_widget(
        Paragraph::new(format!(
            "SYNTRIX  •  {}\n{} hosts discovered · {} open ports",
            state.phase, state.discovered, state.open
        ))
        .cyan(),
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
            .block(Block::bordered().title(" Stage progress "))
            .ratio(ratio)
            .label(label)
            .gauge_style(Style::default().fg(Color::Cyan)),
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
        .block(Block::bordered().title(" Discovery ")),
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
        .block(Block::bordered().title(" Recent open ports ")),
        ports,
    );
    frame.render_widget(
        Paragraph::new(if stopping {
            "Cancellation requested • retaining completed evidence"
        } else {
            "q / Ctrl-C: cancel and write partial results"
        })
        .yellow(),
        footer,
    );
}

pub(crate) fn browse(args: &DashboardArgs, view: &View) -> Result<()> {
    let history = if let Some(dir) = &args.history_dir {
        history(dir)?
    } else {
        vec![]
    };
    let mut sections: Vec<Vec<&Row>> = Section::ALL
        .into_iter()
        .map(|s| view.rows.iter().filter(|r| r.section == s).collect())
        .collect();
    sections.push(history.iter().collect());
    let (_restore, mut ui) = open()?;
    let (mut tab, mut selected, mut scroll) = (0, 0usize, 0u16);
    let mut note = String::new();
    loop {
        ui.draw(|f| draw_browse(f, tab, selected, scroll, &sections[tab], &note))?;
        if !event::poll(Duration::from_millis(200))? {
            continue;
        }
        let Event::Key(k) = event::read()? else {
            continue;
        };
        if k.kind == KeyEventKind::Release {
            continue;
        }
        if quit(k) {
            return Ok(());
        }
        match k.code {
            KeyCode::Tab | KeyCode::Right => {
                tab = (tab + 1) % sections.len();
                selected = 0;
                scroll = 0;
            }
            KeyCode::BackTab | KeyCode::Left => {
                tab = (tab + sections.len() - 1) % sections.len();
                selected = 0;
                scroll = 0;
            }
            KeyCode::Down => {
                selected = (selected + 1).min(sections[tab].len().saturating_sub(1));
                scroll = 0;
            }
            KeyCode::Up => {
                selected = selected.saturating_sub(1);
                scroll = 0;
            }
            KeyCode::PageDown => scroll = scroll.saturating_add(4),
            KeyCode::PageUp => scroll = scroll.saturating_sub(4),
            KeyCode::Char('e') => {
                note = match &args.export {
                    Some(path) => match document::output(Some(path), |out| {
                        bundle::write(out, view, Format::Html)
                    }) {
                        Ok(()) => "HTML export saved".into(),
                        Err(_) => "Export failed (existing file or I/O error)".into(),
                    },
                    None => "Pass --export NEW.html to enable export".into(),
                }
            }
            _ => {}
        }
    }
}

fn draw_browse(
    frame: &mut Frame<'_>,
    tab: usize,
    selected: usize,
    scroll: u16,
    rows: &[&Row],
    note: &str,
) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(frame.area());
    let titles = Section::ALL
        .into_iter()
        .map(|s| Line::raw(s.name()))
        .chain([Line::raw("History")]);
    frame.render_widget(
        Tabs::new(titles)
            .block(Block::bordered().title(" SYNTRIX • saved assessment "))
            .select(tab)
            .highlight_style(Style::default().cyan().bold()),
        header,
    );
    let [list, detail] =
        Layout::horizontal([Constraint::Percentage(48), Constraint::Percentage(52)]).areas(body);
    let visible = list.height.saturating_sub(2).max(1) as usize;
    let offset = selected.saturating_sub(visible.saturating_sub(1));
    let items = rows
        .iter()
        .enumerate()
        .skip(offset)
        .take(visible)
        .map(|(i, r)| {
            let line = format!("{} — {}", r.subject, r.result);
            if selected == i {
                ListItem::new(line).style(Style::default().cyan().bold())
            } else {
                ListItem::new(line)
            }
        })
        .collect::<Vec<_>>();
    frame.render_widget(
        List::new(items).block(Block::bordered().title(format!(" {} records ", rows.len()))),
        list,
    );
    let text = rows
        .get(selected)
        .map_or("No recorded items in this panel.".into(), |r| {
            format!(
                "{}\n\n{}\n\nEvidence\n{}\n\nRecommended action\n{}",
                r.subject,
                r.result,
                r.evidence,
                if r.action.is_empty() {
                    "—"
                } else {
                    &r.action
                }
            )
        });
    frame.render_widget(
        Paragraph::new(text)
            .block(Block::bordered().title(" Evidence detail "))
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        detail,
    );
    frame.render_widget(
        Paragraph::new(format!(
            "← → / Tab: panels · ↑ ↓: select · PgUp/PgDn: details · e: export · q: quit\n{note}"
        ))
        .yellow(),
        footer,
    );
}

fn history(dir: &std::path::Path) -> Result<Vec<Row>> {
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
                        scan.started_at, scan.id, scan.stats.hosts_targeted, scan.stats.ports_open
                    ),
                    action: "Open this file with syntrix dashboard to inspect it.".into(),
                },
            ));
        }
    }
    found.sort_by_key(|(t, _)| std::cmp::Reverse(*t));
    Ok(found.into_iter().map(|(_, r)| r).collect())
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

#[cfg(test)]
mod tests {
    use super::*;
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
}
