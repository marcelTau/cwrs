use aws_sdk_cloudwatchlogs::Client;
use clap::Parser;
use colored::*;
use regex::Regex;
use std::cell::RefCell;
use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Parser, Debug)]
#[command(name = "cwrs")]
#[command(about = "AWS CloudWatch Logs tail tool", long_about = None)]
struct Args {
    /// Comma-separated list of log group names
    #[arg(short, long, value_delimiter = ',', required = true)]
    log_groups: Vec<String>,

    /// Color UUIDs consistently (same UUID = same color)
    #[arg(long)]
    color_uuids: bool,

    /// Highlight a word in red
    #[arg(long)]
    highlight: Option<String>,

    /// How far back to fetch logs (e.g., "5m", "1h", "30s")
    #[arg(long, default_value = "5m", value_parser = humantime::parse_duration)]
    lookback: Duration,

    /// Exclude lines containing this text (can be specified multiple times)
    #[arg(short = 'x', long = "exclude")]
    exclude: Vec<String>,
}

#[derive(Debug)]
struct LogEvent {
    timestamp: i64,
    log_group_name: String,
    message: String,
}

struct UuidColorCache {
    uuid_to_color: HashMap<String, Color>,
    color_index: usize,
    colors: Vec<Color>,
    max_entries: usize,
}

impl UuidColorCache {
    fn new() -> Self {
        Self {
            uuid_to_color: HashMap::new(),
            color_index: 0,
            colors: vec![
                Color::Cyan,
                Color::Green,
                Color::Yellow,
                Color::Blue,
                Color::Magenta,
                Color::Red,
            ],
            max_entries: 100,
        }
    }

    fn get_color(&mut self, uuid: &str) -> Color {
        if let Some(&color) = self.uuid_to_color.get(uuid) {
            return color;
        }

        // Evict oldest entries if cache is full
        if self.uuid_to_color.len() >= self.max_entries {
            self.uuid_to_color.clear();
        }

        let color = self.colors[self.color_index % self.colors.len()];
        self.color_index += 1;
        self.uuid_to_color.insert(uuid.to_string(), color);
        color
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let log_groups: Vec<&str> = args.log_groups.iter().map(|s| s.as_str()).collect();

    println!("Starting CloudWatch Live Tail for log groups: {log_groups:?}");

    // Initialize AWS config from environment (works with aws-vault)
    let config = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
    let client = Client::new(&config);

    // Create color mapping for log groups
    let color_map = create_color_map(&log_groups);

    // Create UUID color cache for consistent UUID coloring
    let uuid_cache = RefCell::new(UuidColorCache::new());

    // Fetch recent logs for each log group
    println!(
        "Fetching last {} of logs...\n",
        humantime::format_duration(args.lookback)
    );
    let mut all_events = fetch_recent_logs(&client, &log_groups, args.lookback).await?;

    // Sort all events by timestamp
    all_events.sort_by_key(|e| e.timestamp);

    // Print historical events with log group prefix
    for event in all_events {
        if should_exclude(&event.message, &args.exclude) {
            continue;
        }
        print_log_line(
            &event.log_group_name,
            &event.message,
            &color_map,
            &uuid_cache,
            args.color_uuids,
            args.highlight.as_deref(),
        );
    }

    println!("\n--- Live tail starting ---\n");

    // Get ARNs for the log groups
    let log_group_arns = get_log_group_arns(&client, &log_groups).await?;

    // Start live tail
    let output = client
        .start_live_tail()
        .set_log_group_identifiers(Some(log_group_arns))
        .send()
        .await?;

    // Get the response stream
    let mut stream = output.response_stream;

    // Process events from the stream
    loop {
        match stream.recv().await {
            Ok(Some(stream_event)) => {
                use aws_sdk_cloudwatchlogs::types::StartLiveTailResponseStream;

                match stream_event {
                    StartLiveTailResponseStream::SessionStart(_session_start) => {
                        // Session started successfully
                    }
                    StartLiveTailResponseStream::SessionUpdate(update) => {
                        // Process log events
                        for log_event in update.session_results() {
                            if let Some(message) = log_event.message() {
                                if should_exclude(message, &args.exclude) {
                                    continue;
                                }
                                // Extract log group name from identifier (ARN or name)
                                let log_group_name = log_event
                                    .log_group_identifier()
                                    .and_then(extract_log_group_name)
                                    .unwrap_or("unknown");

                                print_log_line(
                                    log_group_name,
                                    message,
                                    &color_map,
                                    &uuid_cache,
                                    args.color_uuids,
                                    args.highlight.as_deref(),
                                );
                            }
                        }
                    }
                    _ => {
                        // Handle unknown variants
                    }
                }
            }
            Ok(None) => {
                // Stream ended
                break;
            }
            Err(e) => {
                eprintln!("Error receiving event: {e:?}");
                break;
            }
        }
    }

    Ok(())
}

async fn get_log_group_arns(
    client: &Client,
    log_groups: &[&str],
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut log_group_arns = Vec::new();

    for log_group_name in log_groups {
        let response = client
            .describe_log_groups()
            .log_group_name_prefix(*log_group_name)
            .send()
            .await?;

        for log_group in response.log_groups() {
            if log_group.log_group_name() == Some(log_group_name) {
                if let Some(arn) = log_group.arn() {
                    // Remove trailing :* if present
                    let arn = arn.strip_suffix(":*").unwrap_or(arn);
                    log_group_arns.push(arn.to_string());
                }
                break;
            }
        }
    }

    if log_group_arns.is_empty() {
        eprintln!("Error: No log groups found matching the specified names");
        std::process::exit(1);
    }

    Ok(log_group_arns)
}

async fn fetch_recent_logs(
    client: &Client,
    log_groups: &[&str],
    lookback: Duration,
) -> Result<Vec<LogEvent>, Box<dyn std::error::Error>> {
    let start_time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64
        - lookback.as_millis() as i64;

    let mut all_events = Vec::new();

    for log_group_name in log_groups {
        let mut next_token: Option<String> = None;

        loop {
            let mut request = client
                .filter_log_events()
                .log_group_name(*log_group_name)
                .start_time(start_time);

            if let Some(token) = next_token {
                request = request.next_token(token);
            }

            let response = request.send().await?;

            // Collect events from this response
            for event in response.events() {
                if let (Some(timestamp), Some(message)) = (event.timestamp(), event.message()) {
                    all_events.push(LogEvent {
                        timestamp,
                        log_group_name: log_group_name.to_string(),
                        message: message.to_string(),
                    });
                }
            }

            // Check if there are more pages
            if let Some(token) = response.next_token() {
                next_token = Some(token.to_string());
            } else {
                break;
            }
        }
    }

    Ok(all_events)
}

fn extract_log_group_name(identifier: &str) -> Option<&str> {
    // Identifier format: account-id:log-group-name
    let parts: Vec<&str> = identifier.split(':').collect();
    if parts.len() >= 2 {
        Some(parts[1])
    } else {
        Some(identifier)
    }
}

fn create_color_map(log_groups: &[&str]) -> HashMap<String, Color> {
    let colors = [
        Color::Cyan,
        Color::Green,
        Color::Yellow,
        Color::Blue,
        Color::Magenta,
        Color::Red,
        Color::BrightCyan,
        Color::BrightGreen,
        Color::BrightYellow,
        Color::BrightBlue,
        Color::BrightMagenta,
        Color::BrightRed,
    ];

    log_groups
        .iter()
        .enumerate()
        .map(|(i, name)| (name.to_string(), colors[i % colors.len()]))
        .collect()
}

fn print_log_line(
    log_group_name: &str,
    message: &str,
    color_map: &HashMap<String, Color>,
    uuid_cache: &RefCell<UuidColorCache>,
    color_uuids: bool,
    highlight: Option<&str>,
) {
    // Check if message contains WARN or ERROR keywords
    let is_error_level = message.contains("WARN") || message.contains("ERROR");

    let color = if is_error_level {
        Color::Red
    } else {
        color_map
            .get(log_group_name)
            .copied()
            .unwrap_or(Color::White)
    };

    let formatted_name = format!("[{log_group_name:<18}]");

    // Process message for UUID coloring if enabled
    let mut processed_message = if color_uuids && !is_error_level {
        colorize_uuids(message, uuid_cache)
    } else {
        message.to_string()
    };

    // Apply word highlighting if enabled (skip for error lines which are already red)
    if let Some(word) = highlight {
        if !is_error_level {
            processed_message = highlight_word(&processed_message, word);
        }
    }

    if is_error_level {
        // Color the entire line red for error/warn messages
        print!(
            "{}",
            format!("{formatted_name} {processed_message}").color(color)
        );
    } else {
        // Only color the log group name for normal messages
        print!("{} {}", formatted_name.color(color), processed_message);
    }

    // Only add newline if message doesn't already end with one
    if !message.ends_with('\n') {
        println!();
    }
}

fn highlight_word(message: &str, word: &str) -> String {
    message.replace(word, &word.red().bold().to_string())
}

fn should_exclude(message: &str, exclude_patterns: &[String]) -> bool {
    exclude_patterns
        .iter()
        .any(|pattern| message.contains(pattern))
}

fn colorize_uuids(message: &str, uuid_cache: &RefCell<UuidColorCache>) -> String {
    // UUID regex pattern (standard 8-4-4-4-12 format)
    let uuid_regex =
        Regex::new(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
            .unwrap();

    let mut result = String::new();
    let mut last_end = 0;

    for mat in uuid_regex.find_iter(message) {
        // Add text before this UUID
        result.push_str(&message[last_end..mat.start()]);

        // Get color for this UUID and add colored UUID
        let uuid = mat.as_str();
        let color = uuid_cache.borrow_mut().get_color(uuid);
        result.push_str(&uuid.color(color).bold().to_string());

        last_end = mat.end();
    }

    // Add remaining text after last UUID
    result.push_str(&message[last_end..]);
    result
}
