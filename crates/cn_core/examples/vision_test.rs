//! Does a sent image actually reach + get understood by the model? Sends a known
//! test image (a red circle + the text "CYBER42") through the SAME multimodal wire
//! the desktop uses (`ChatMessage::user_with_images` → OpenAI `image_url` content
//! part) and prints the model's description. If the reply mentions "CYBER42" / a
//! red circle, images work end-to-end; if it says it can't see an image or ignores
//! it, the image isn't reaching/understood server-side.
//!
//!   cargo run -p cn_core --example vision_test [model-id] [dataurl-file] [buffered|stream|tools] [after-tool]
use std::sync::Arc;
use std::time::{Duration, Instant};

use cn_core::auth::inference::{ChatCompletionsClient, ChatMessage};
use cn_core::tools::completer::{Completer, OauthCompleter};

#[tokio::main]
async fn main() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let model = std::env::args().nth(1).unwrap_or_else(|| "cyberneurova-qwen3.8-lite".into());
    let b64_file = std::env::args().nth(2).unwrap_or_else(|| {
        std::env::temp_dir()
            .join("cn-vision-test.png.b64.txt")
            .to_string_lossy()
            .into_owned()
    });
    let data_url = match std::fs::read_to_string(&b64_file) {
        Ok(s) => s.trim().to_string(),
        Err(e) => {
            eprintln!("could not read data-url file {b64_file}: {e}");
            std::process::exit(1);
        }
    };
    println!("=== VISION TEST · model {model} · image {} chars ===\n", data_url.len());

    let client = Arc::new(ChatCompletionsClient::new().expect("client"));
    let completer = match OauthCompleter::from_keyring(client, model.clone()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("auth failed (signed in?): {e:?}");
            std::process::exit(1);
        }
    };

    // `after-tool` (4th arg): the image arrives the way the agent loop sends it, as
    // a user message right after a FileRead call and its result.
    let after_tool = std::env::args().nth(4).as_deref() == Some("after-tool");
    let messages = if after_tool {
        use cn_core::auth::inference::{ToolCall, ToolCallFunction};
        // CN_PAD_SYSTEM=<chars>: pad the system prompt to the agent's size.
        let pad = std::env::var("CN_PAD_SYSTEM").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
        let system = format!("You are a helpful assistant that can see images.{}", " Follow the project rules carefully.".repeat(pad / 36));
        let mut m = vec![
            ChatMessage::system(system),
            ChatMessage::user("screen.png is a screenshot. What does its big button say, and what colour is it?"),
            ChatMessage::assistant_with_tool_calls(
                "",
                vec![ToolCall {
                    id: "call_1".into(),
                    kind: "function".into(),
                    function: ToolCallFunction { name: "FileRead".into(), arguments: r#"{"path":"screen.png"}"#.into() },
                }],
            ),
            ChatMessage::tool("call_1", r#"<tool_result name="FileRead" ok="true">{"path":"screen.png","image":true,"view":"the image is attached right after these results for you to look at"}</tool_result>"#),
            ChatMessage::user_with_images("The screenshot you just took: (the image file you opened with FileRead)", vec![data_url]),
        ];
        // CN_TRAILING_USER=1: a text-only user message after the image, as the agent's
        // per-step self-check note lands.
        // CN_TRAILING_TURN=1: a reply and a follow-up question after the image, as
        // when a user asks about their own picture a second time.
        if std::env::var("CN_TRAILING_TURN").is_ok() {
            m.push(ChatMessage::assistant("I've opened it."));
            m.push(ChatMessage::user("What does the big button say, and what colour is it?"));
        }
        if std::env::var("CN_TRAILING_USER").is_ok() {
            m.push(ChatMessage::user("[awareness] Self-check - step 2. Goal: answer the user's question about screen.png."));
        }
        m
    } else {
        vec![
            ChatMessage::system("You are a helpful assistant that can see images."),
            ChatMessage::user_with_images(
                "What is in this image? Read any text verbatim and name the shapes and colors.",
                vec![data_url],
            ),
        ]
    };

    // Which wire path to exercise (the server has separate code paths for each):
    //   buffered  — non-streaming, no tools        (`complete`)
    //   stream    — SSE streaming, no tools        (`complete_streaming`)
    //   tools     — SSE streaming WITH a tools array — what the desktop app sends
    let mode = std::env::args().nth(3).unwrap_or_else(|| "buffered".into());

    // The exact `messages` JSON on the wire (base64 elided) — what the server
    // asked for when an image request fails.
    if let Ok(mut v) = serde_json::to_value(&messages) {
        if let Some(arr) = v.as_array_mut() {
            for m in arr.iter_mut() {
                if let Some(parts) = m.get_mut("content").and_then(|c| c.as_array_mut()) {
                    for p in parts.iter_mut() {
                        if let Some(u) = p.pointer_mut("/image_url/url") {
                            let s = u.as_str().unwrap_or("").to_string();
                            *u = serde_json::Value::String(format!("{}…({} chars)", &s[..s.len().min(40)], s.len()));
                        }
                    }
                }
            }
        }
        println!("mode: {mode}\nrequest messages:\n{}\n", serde_json::to_string_pretty(&v).unwrap_or_default());
    }

    let t = Instant::now();
    let call = async {
        match mode.as_str() {
            "stream" => {
                let mut sink = |_: &str| {};
                completer.complete_streaming(&messages, &mut sink).await
            }
            "tools" => {
                let tools = vec![cn_core::auth::inference::Tool {
                    kind: "function".into(),
                    function: cn_core::auth::inference::ToolFunction {
                        name: "FileRead".into(),
                        description: Some("Read a file".into()),
                        parameters: serde_json::json!({"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}),
                    },
                }];
                // CN_PAD_TOOLS=<n>: n more tool definitions, as the agent sends ~40.
                let mut tools = tools;
                let extra = std::env::var("CN_PAD_TOOLS").ok().and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
                for n in 0..extra {
                    tools.push(cn_core::auth::inference::Tool {
                        kind: "function".into(),
                        function: cn_core::auth::inference::ToolFunction {
                            name: format!("Tool{n}"),
                            description: Some("Does one more thing in the project. ".repeat(20)),
                            parameters: serde_json::json!({"type":"object","properties":{"a":{"type":"string","description":"an argument"},"b":{"type":"integer"}},"required":["a"]}),
                        },
                    });
                }
                let mut sink = |_: &str| {};
                let side = cn_core::auth::inference::StreamSidechannel::default();
                completer.complete_streaming_tools(&messages, &tools, &mut sink, side).await
            }
            _ => completer.complete(&messages).await,
        }
    };
    match tokio::time::timeout(Duration::from_secs(90), call).await {
        Err(_) => println!("TIMED OUT after 90s"),
        Ok(Err(e)) => println!("ERROR: {e:?}"),
        Ok(Ok(reply)) => {
            println!("=== REPLY ({} ms) ===\n{}\n", t.elapsed().as_millis(), reply.trim());
            let lc = reply.to_lowercase();
            let saw_text = lc.contains("cyber42") || lc.contains("cyber 42");
            let saw_shape = lc.contains("circle") || lc.contains("red");
            println!("=== VERDICT ===");
            println!("  mentions the text 'CYBER42' : {saw_text}");
            println!("  mentions a red circle       : {saw_shape}");
            println!(
                "  {}",
                if saw_text || saw_shape {
                    "PASS — the model SAW the image (vision/captioning works end-to-end)."
                } else {
                    "FAIL — the model did NOT describe the image (image not reaching/understood)."
                }
            );
        }
    }
}
