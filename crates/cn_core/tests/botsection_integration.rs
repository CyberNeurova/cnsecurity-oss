//! Live round-trip test of the bot-section client against the dev engine.
//! Ignored by default (needs network + `CN_BOTSECTION_TOKEN`). Run with:
//!
//! ```text
//! CN_BOTSECTION_TOKEN=<dev-token> \
//!   cargo test -p cn_core --test botsection_integration -- --ignored --nocapture
//! ```
//!
//! Exercises: list agents → create → list (present) → open a DM → post a message
//! → read it back by seq → delete the room + agent. Proves the client + the live
//! contacts/rooms/messages surface end-to-end.

use cn_core::api::botsection as bs;

#[tokio::test]
#[ignore = "live: needs network + CN_BOTSECTION_TOKEN"]
async fn contacts_rooms_messages_roundtrip() {
    // reqwest uses rustls — install the crypto provider before the first request.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    // Create a contact.
    let mut new = bs::NewAgent::default();
    new.name = "Test Contact".to_string();
    new.title = Some("integration".to_string());
    new.capabilities = vec!["read_file".to_string(), "web_search".to_string()];
    let agent = bs::create_agent(&new).await.expect("create_agent");
    assert_eq!(agent.name, "Test Contact");
    eprintln!("created agent {}", agent.agent_id);

    // It shows up in the list.
    let agents = bs::list_agents(false).await.expect("list_agents");
    assert!(agents.iter().any(|a| a.agent_id == agent.agent_id), "new agent should be listed");

    // Open a DM with it, post a message, read it back by seq.
    let room = bs::create_room("dm", Some(&agent.agent_id), Some("Test DM")).await.expect("create_room dm");
    assert_eq!(room.kind, "dm");
    let blocks = serde_json::json!([{ "type": "text", "text": "hello from the integration test" }]);
    let nonce = format!("test-{}", agent.agent_id);
    let msg = bs::post_message(&room.room_id, &blocks, Some(&nonce)).await.expect("post_message");
    assert_eq!(msg.room_id, room.room_id);

    let history = bs::get_messages(&room.room_id, None, None).await.expect("get_messages");
    assert!(history.iter().any(|m| m.message_id == msg.message_id), "posted message should be in history");
    eprintln!("room {} has {} message(s)", room.room_id, history.len());

    // Idempotency: re-posting with the same nonce returns the original (no dup).
    let again = bs::post_message(&room.room_id, &blocks, Some(&nonce)).await.expect("re-post");
    assert_eq!(again.message_id, msg.message_id, "same nonce must return the original message");

    // Cleanup.
    bs::delete_room(&room.room_id).await.expect("delete_room");
    bs::delete_agent(&agent.agent_id).await.expect("delete_agent");
    eprintln!("cleaned up");
}

/// Probe: how does the engine attribute an AGENT reply? Post a run + a message
/// carrying runId/senderId/senderType and print what comes back, so we know how
/// to make an on-device reply render as the agent (not the human).
#[tokio::test]
#[ignore = "live: probes agent-message attribution"]
async fn probe_agent_message_attribution() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mut new = bs::NewAgent::default();
    new.name = "Probe Agent".to_string();
    let agent = bs::create_agent(&new).await.expect("create_agent");
    let room = bs::create_room("dm", Some(&agent.agent_id), Some("Probe")).await.expect("create_room");
    let run = bs::create_run(&room.room_id, &agent.agent_id, Some("user"), None, None).await.expect("create_run");
    eprintln!("run {} status={}", run.run_id, run.status);

    let body = serde_json::json!({
        "text": "this is an agent reply",
        "runId": run.run_id,
        "senderId": agent.agent_id,
        "senderType": "agent",
    });
    match bs::post_message_full(&room.room_id, &body).await {
        Ok(m) => eprintln!(
            "AGENT MSG → senderType={:?} senderId={:?} runId={:?}",
            m.sender_type, m.sender_id, m.run_id
        ),
        Err(e) => eprintln!("AGENT MSG post failed: {}", e.to_user_string()),
    }

    // Does a custom BLOCK field survive the jsonb round-trip? If so we can mark
    // agent replies at the block level until the engine adds agent senders.
    let marked = serde_json::json!({
        "blocks": [{ "type": "text", "text": "reply", "authorAgentId": agent.agent_id, "authorName": "Probe Agent" }]
    });
    if let Ok(m) = bs::post_message_full(&room.room_id, &marked).await {
        let got = bs::get_messages(&room.room_id, Some(m.seq - 1), None).await.unwrap_or_default();
        let stored = got.iter().find(|x| x.message_id == m.message_id);
        eprintln!("BLOCK ROUNDTRIP → {}", serde_json::to_string(&stored.map(|s| &s.blocks)).unwrap_or_default());
    }

    bs::delete_room(&room.room_id).await.ok();
    bs::delete_agent(&agent.agent_id).await.ok();
}
