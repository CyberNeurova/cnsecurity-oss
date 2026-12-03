//! Mission state-machine tests with a scripted agent.

    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Mutex;

    /// A scripted agent: one queue per step kind, and a log of every call.
    #[derive(Default)]
    struct Scripted {
        queue: Mutex<BTreeMap<StepKind, VecDeque<Result<String, String>>>>,
        calls: Mutex<Vec<StepKind>>,
        prompts: Mutex<Vec<(StepKind, String)>>,
        policies: Mutex<Vec<Option<Vec<String>>>>,
    }

    impl Scripted {
        fn push(&self, kind: StepKind, reply: impl Into<String>) {
            self.queue
                .lock()
                .unwrap()
                .entry(kind)
                .or_default()
                .push_back(Ok(reply.into()));
        }

        fn push_err(&self, kind: StepKind, error: &str) {
            self.queue
                .lock()
                .unwrap()
                .entry(kind)
                .or_default()
                .push_back(Err(error.into()));
        }

        fn count(&self, kind: StepKind) -> usize {
            self.calls.lock().unwrap().iter().filter(|k| **k == kind).count()
        }

        fn prompts_for(&self, kind: StepKind) -> Vec<String> {
            self.prompts
                .lock()
                .unwrap()
                .iter()
                .filter(|(k, _)| *k == kind)
                .map(|(_, p)| p.clone())
                .collect()
        }
    }

    #[async_trait]
    impl MissionAgent for Scripted {
        async fn step_with(
            &self,
            kind: StepKind,
            prompt: &str,
            workdir: &Path,
            policy: &StepPolicy,
        ) -> Result<String, String> {
            self.policies.lock().unwrap().push(policy.tool_tags.clone());
            self.step(kind, prompt, workdir).await
        }

        async fn step(
            &self,
            kind: StepKind,
            prompt: &str,
            _workdir: &Path,
        ) -> Result<String, String> {
            self.calls.lock().unwrap().push(kind);
            self.prompts.lock().unwrap().push((kind, prompt.to_string()));
            self.queue
                .lock()
                .unwrap()
                .get_mut(&kind)
                .and_then(|q| q.pop_front())
                .unwrap_or_else(|| Err(format!("no scripted {kind:?} step")))
        }
    }

    fn base_spec(dir: &Path) -> MissionSpec {
        MissionSpec::new("Review the sample for bugs", dir)
            .with_pack("generalist")
            .with_inputs(["local sample"])
    }

    fn limits() -> MissionLimits {
        MissionLimits {
            max_tasks: 6,
            max_parallel: 1,
            max_attempts: 2,
            max_depth: 1,
            max_steps: 30,
            require_verified: true,
            max_verify_repairs: 1,
            allow_command_checks: false,
            // The older tests script exactly the classic steps; the tests for
            // diagnosis and review turn these on themselves.
            diagnose_failures: false,
            max_review_rounds: 0,
            max_adapt_rounds: 0,
            max_transient_retries: 2,
            transient_backoff: std::time::Duration::ZERO,
        }
    }

    fn plan_json(entries: &[(&str, &str, bool)]) -> String {
        let tasks: Vec<serde_json::Value> = entries
            .iter()
            .map(|(title, prompt, decompose)| {
                serde_json::json!({
                    "title": title, "prompt": prompt, "phase": "recon", "decompose": decompose
                })
            })
            .collect();
        format!("<plan>{}</plan>", serde_json::json!({ "tasks": tasks }))
    }

    async fn run(
        spec: MissionSpec,
        agent: &Scripted,
        store: &MissionStore,
        events: &mut Vec<MissionEvent>,
    ) -> MissionOutcome {
        run_mission(spec, &GeneralistProfile, agent, store, &mut |e| events.push(e)).await
    }

    /// A `report.md` that was already in the folder (an earlier mission's, a
    /// file a task wrote, the user's own) is not this mission's report.
    #[tokio::test]
    async fn a_report_already_in_the_folder_is_kept_not_adopted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("report.md"), "# Someone else's report").unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push(StepKind::Execute, "A done");
        agent.push(StepKind::Verify, "VERIFIED: A evidence");
        agent.push(StepKind::Report, "# Report\nthis mission");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();

        let out = run(spec.clone(), &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(
            std::fs::read_to_string(out.report_path.clone().unwrap()).unwrap(),
            "# Report\nthis mission",
            "the mission delivered a report it did not write"
        );
        let kept: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("report.") && n != "report.md"))
            .collect();
        assert_eq!(kept.len(), 1, "the existing file was not kept: {kept:?}");
        assert_eq!(std::fs::read_to_string(&kept[0]).unwrap(), "# Someone else's report");

        // Resumed, the finished mission keeps its own report and writes nothing new.
        let again = run(spec, &agent, &store, &mut events).await;
        assert_eq!(std::fs::read_to_string(again.report_path.unwrap()).unwrap(), "# Report\nthis mission");
    }

    /// "hey" is answered, not planned into goals; nothing runs and no report is written.
    #[tokio::test]
    async fn a_message_that_needs_no_work_is_answered_without_a_plan() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits()).with_plan_approval(true);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, "<answer>Hi! The last run finished; what next?</answer>");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();

        let out = run(spec.clone(), &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.state.phase, Phase::Done);
        assert_eq!(out.state.answer.as_deref(), Some("Hi! The last run finished; what next?"));
        assert!(out.state.tasks.is_empty() && out.report_path.is_none());
        assert_eq!(agent.count(StepKind::Execute) + agent.count(StepKind::Report), 0);
        let again = run(spec, &agent, &store, &mut events).await;
        assert_eq!((again.state.phase, agent.count(StepKind::Plan)), (Phase::Done, 1));
    }

    /// As gemma4:12b wrote it: one object a goal, brackets that don't match, `\'`.
    #[test]
    fn a_plan_with_broken_brackets_keeps_every_goal_or_none() {
        let reply = "<plan>\n{\"tasks\":[{\"title\":\"A\",\"prompt\":\"a\",\"checks\":[{\"type\":\"file_exists\",\"path\":\"x\"}]}\n{\"tasks\":[{\"title\":\"B\",\"prompt\":\"say \\'hi\\'\"}]}]}\n</plan>";
        let t = parse_plan(reply);
        assert_eq!(t.iter().map(|t| t.title.as_str()).collect::<Vec<_>>(), ["A", "B"]);
        assert!(t[0].checks.len() == 1 && t[1].prompt == "say 'hi'");
        let missing = "<plan>{\"tasks\":[{\"title\":\"A\",\"prompt\":\"{x}\",\"checks\":[{\"type\":\"t\"}]}], {\"title\":\"B\",\"checks\":[{\"type\":\"t\"}]], {\"title\":\"C\",\"prompt\":\"c\"}]}</plan>";
        assert_eq!(parse_plan(missing).len(), 3, "a missing brace");
        assert!(parse_plan("<plan>{\"tasks\":[{\"title\":\"A\",\"prompt\":\"a\"}, {\"title\":\"B\",\"pro </plan>").is_empty());
        assert!(parse_plan("<plan>{\"tasks\":[{\"title\":\"A\",\"prompt\":\"a\"}").is_empty(), "cut off");
    }

    /// The plan says `app.py`; the agent may only write in the output folder.
    #[tokio::test]
    async fn a_check_also_looks_in_the_output_folder() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("out")).unwrap();
        std::fs::write(dir.path().join("out/app.py"), "x = 1").unwrap();
        std::fs::write(dir.path().join("secret.py"), "x").unwrap();
        let ok = |path: &str, output: Option<&'static str>| {
            let (check, dir) = (Check::FileExists { path: path.into() }, dir.path().to_path_buf());
            async move { checks::run(&checks::placed(&check, &dir, output), &dir, &limits()).await.ok }
        };
        assert!(ok("app.py", Some("out")).await && ok("out/app.py", Some("out")).await);
        assert!(!ok("app.py", None).await && !ok("other.py", Some("out")).await);
        assert!(!ok("../out/nothing.py", Some("out")).await);
    }

    #[tokio::test]
    async fn a_message_is_routed_before_anything_is_planned() {
        async fn go(message: &str, replies: Vec<(StepKind, String)>) -> (MissionOutcome, Scripted) {
            let dir = tempfile::tempdir().unwrap();
            let agent = Scripted::default();
            for (kind, reply) in replies {
                agent.push(kind, reply);
            }
            let spec = base_spec(dir.path()).with_limits(limits()).with_message(Some(message.into()));
            let out = run(spec, &agent, &MissionStore::new(dir.path()), &mut Vec::new()).await;
            (out, agent)
        }
        let work = || {
            vec![
                (StepKind::Plan, plan_json(&[("A", "do A", false)])),
                (StepKind::Execute, "A done".to_string()),
                (StepKind::Verify, "VERIFIED: A evidence".to_string()),
                (StepKind::Report, "# Report".to_string()),
            ]
        };

        let (out, agent) = go("hey", vec![(StepKind::Plan, "<answer>Hey! What should I look at?</answer>".into())]).await;
        assert_eq!(out.state.answer.as_deref(), Some("Hey! What should I look at?"));
        assert!(out.state.tasks.is_empty() && agent.count(StepKind::Plan) == 1);

        let (out, agent) = go(
            "what is on line 12?",
            vec![(StepKind::Plan, "<plan>direct</plan>".into()), (StepKind::Talk, "It builds the query.".into())],
        )
        .await;
        assert_eq!((out.state.phase, out.state.answer.as_deref()), (Phase::Done, Some("It builds the query.")));
        assert!(out.state.tasks.is_empty() && out.report_path.is_none());
        assert_eq!(agent.count(StepKind::Execute) + agent.count(StepKind::Verify) + agent.count(StepKind::Report), 0);

        let mut replies = vec![(StepKind::Plan, "<plan>engagement</plan>".to_string())];
        replies.extend(work());
        let (out, agent) = go("pentest the site", replies).await;
        assert!(out.state.answer.is_none() && out.state.tasks.len() == 1 && agent.count(StepKind::Plan) == 2);

        // A long brief isn't asked about.
        let (_, agent) = go(&"test it ".repeat(600), work()).await;
        assert_eq!(agent.count(StepKind::Plan), 1);
    }

    #[tokio::test]
    async fn a_plan_beside_an_answer_tag_is_still_a_plan() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, format!("<answer>on it</answer>{}", plan_json(&[("A", "do A", false)])));
        agent.push(StepKind::Execute, "A done");
        agent.push(StepKind::Verify, "VERIFIED: A evidence");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let out = run(spec, &agent, &store, &mut Vec::new()).await;
        assert!(out.state.answer.is_none() && out.state.tasks.len() == 1, "{:?}", out.state.answer);
    }

    #[tokio::test]
    async fn plan_execute_verify_report_is_durable_and_resumable() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false), ("B", "do B", false)]));
        agent.push(StepKind::Execute, "A done");
        agent.push(StepKind::Execute, "B done");
        agent.push(StepKind::Verify, "VERIFIED: A evidence");
        agent.push(StepKind::Verify, "VERIFIED: B evidence");
        agent.push(StepKind::Report, "# Report\nall good");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();

        let out = run(spec.clone(), &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.state.phase, Phase::Done);
        assert_eq!(out.state.tasks.len(), 2);
        assert!(out.state.tasks.iter().all(|t| t.status == TaskStatus::Done));
        assert!(out.state.tasks.iter().all(|t| t.verification == Verification::Verified));
        assert_eq!(std::fs::read_to_string(out.report_path.unwrap()).unwrap(), "# Report\nall good");
        assert!(store.state_path().exists());
        assert!(events.iter().any(|e| matches!(e, MissionEvent::Phase(Phase::Verify))));
        // A finished mission is not re-run.
        let again = run(spec, &agent, &store, &mut events).await;
        assert_eq!(again.state.phase, Phase::Done);
        assert_eq!(agent.count(StepKind::Plan), 1);
    }

    #[tokio::test]
    async fn the_pack_capabilities_reach_every_step() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: evidence");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        let expected = GeneralistProfile.tool_tags();
        let seen = agent.policies.lock().unwrap();
        assert!(!seen.is_empty());
        assert!(seen.iter().all(|p| *p == expected), "{seen:?}");
        assert!(!expected.as_ref().unwrap().contains(&"security".to_string()));
    }

    #[tokio::test]
    async fn resumes_at_the_pending_task_without_replanning() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let store = MissionStore::new(dir.path());
        let mut state = MissionState::new(&spec);
        state.phase = Phase::Execute;
        state.tasks = vec![
            {
                let mut t = MissionTask::new(
                    "t1".into(),
                    None,
                    0,
                    "A".into(),
                    "do A".into(),
                    "recon".into(),
                );
                t.status = TaskStatus::Done;
                t.result = Some("A done".into());
                t.verification = Verification::Verified;
                t
            },
            MissionTask::new("t2".into(), None, 0, "B".into(), "do B".into(), "scan".into()),
        ];
        store.save(&mut state).unwrap();

        let agent = Scripted::default();
        agent.push(StepKind::Execute, "B done");
        agent.push(StepKind::Verify, "VERIFIED: B evidence");
        agent.push(StepKind::Report, "# Report");
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Plan), 0);
        assert_eq!(agent.count(StepKind::Execute), 1);
        assert_eq!(out.state.phase, Phase::Done);
    }

    #[tokio::test]
    async fn an_unparseable_plan_falls_back_to_one_task_and_the_cap_holds() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = base_spec(dir.path()).with_limits(limits());
        spec.limits.max_tasks = 2;
        let agent = Scripted::default();
        agent.push(StepKind::Plan, "I could not decide, sorry.");
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: evidence");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.state.tasks.len(), 1);
        assert_eq!(out.state.tasks[0].title, "Review the sample for bugs");

        // The cap also applies when the planner over-delivers.
        let dir = tempfile::tempdir().unwrap();
        let mut spec = base_spec(dir.path()).with_limits(limits());
        spec.limits.max_tasks = 2;
        let agent = Scripted::default();
        agent.push(
            StepKind::Plan,
            plan_json(&[("A", "a", false), ("B", "b", false), ("C", "c", false)]),
        );
        let store = MissionStore::new(dir.path());
        let out = run_mission(spec, &GeneralistProfile, &agent, &store, &mut |_| {}).await;
        assert_eq!(out.state.tasks.len(), 2);
    }

    #[tokio::test]
    async fn parallel_leaf_tasks_finish_in_one_batch() {
        let dir = tempfile::tempdir().unwrap();
        let mut limits = limits();
        limits.max_parallel = 2;
        let spec = base_spec(dir.path()).with_limits(limits);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false), ("B", "do B", false)]));
        agent.push(StepKind::Execute, "a done");
        agent.push(StepKind::Execute, "b done");
        agent.push(StepKind::Verify, "VERIFIED: a");
        agent.push(StepKind::Verify, "VERIFIED: b");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Execute), 2);
        assert!(out.state.tasks.iter().all(|t| t.status == TaskStatus::Done));
    }

    #[tokio::test]
    async fn a_failed_task_is_retried_and_then_reported() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push_err(StepKind::Execute, "transient");
        agent.push(StepKind::Execute, "done now");
        agent.push(StepKind::Verify, "VERIFIED: evidence");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Execute), 2);
        assert_eq!(out.state.tasks[0].attempts, 2);
        assert_eq!(out.state.tasks[0].status, TaskStatus::Done);
    }

    #[tokio::test]
    async fn a_task_can_decompose_into_children_within_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Big", "do everything", true)]));
        agent.push(
            StepKind::Decompose,
            plan_json(&[("Child A", "do a", false), ("Child B", "do b", false)]),
        );
        agent.push(StepKind::Execute, "a done");
        agent.push(StepKind::Execute, "b done");
        agent.push(StepKind::Verify, "VERIFIED: a evidence");
        agent.push(StepKind::Verify, "VERIFIED: b evidence");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Decompose), 1);
        assert_eq!(out.state.tasks.len(), 3);
        assert_eq!(out.state.tasks[0].status, TaskStatus::Done);
        assert!(out.state.tasks[1..].iter().all(|t| t.status == TaskStatus::Done));
        assert_eq!(out.state.phase, Phase::Done);
    }

    /// The agent-call limit is a runaway backstop. Reaching it pauses the
    /// mission where it is; it does not fail it, and a resume carries on.
    #[tokio::test]
    async fn the_call_backstop_pauses_and_a_resume_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = base_spec(dir.path()).with_limits(limits());
        spec.limits.max_steps = 1;
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false), ("B", "do B", false)]));
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec.clone(), &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Paused);
        assert!(out.error.is_none(), "a pause is not an error: {:?}", out.error);
        assert_eq!(out.stop.as_ref().map(|s| s.reason), Some(StopReason::StepBudget));
        assert_eq!(agent.count(StepKind::Execute), 0);
        assert_eq!(out.state.tasks.len(), 2, "the plan is kept");

        // The limit is per run, so the same mission continues with room to work.
        spec.limits.max_steps = 30;
        agent.push(StepKind::Execute, "a done");
        agent.push(StepKind::Verify, "VERIFIED: a");
        agent.push(StepKind::Execute, "b done");
        agent.push(StepKind::Verify, "VERIFIED: b");
        agent.push(StepKind::Report, "# Report");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Plan), 1, "a resume does not plan again");
        assert!(out.stop.is_none());
    }

    fn plan_with_checks(checks: serde_json::Value) -> String {
        let plan = serde_json::json!({
            "tasks": [{
                "title": "A", "prompt": "do A", "phase": "recon",
                "checks": checks
            }]
        });
        format!("<plan>{plan}</plan>")
    }

    #[tokio::test]
    async fn objective_checks_verify_without_a_model() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("marker"), "ok").unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(
            StepKind::Plan,
            plan_with_checks(serde_json::json!([
                {"type": "file_exists", "path": "marker"},
                {"type": "file_contains", "path": "marker", "needle": "ok"}
            ])),
        );
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.state.tasks[0].verification, Verification::Verified);
        assert_eq!(agent.count(StepKind::Verify), 0, "checks replace the model verifier");
        assert!(out.state.tasks[0].verification_detail.as_deref().unwrap().contains("marker"));
    }

    #[tokio::test]
    async fn file_contains_ignores_case_but_not_content() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.md"), "## Tech Profile\nnginx").unwrap();
        let check = |needle: &str| Check::FileContains { path: "notes.md".into(), needle: needle.into() };
        let found = checks::run(&check("tech profile"), dir.path(), &limits()).await;
        assert!(found.ok && found.detail.contains("ignoring case"), "{}", found.detail);
        assert!(checks::run(&check("Tech Profile"), dir.path(), &limits()).await.ok);
        assert!(!checks::run(&check("apache"), dir.path(), &limits()).await.ok);
    }

    #[test]
    fn step_notices_use_the_right_article() {
        assert_eq!(StepKind::Execute.article(), "an");
        assert_eq!(StepKind::Plan.article(), "a");
    }

    #[tokio::test]
    async fn a_failing_check_repairs_then_fails_with_the_report() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = base_spec(dir.path()).with_limits(limits());
        spec.limits.max_verify_repairs = 1;
        let agent = Scripted::default();
        agent.push(
            StepKind::Plan,
            plan_with_checks(serde_json::json!([{"type": "file_exists", "path": "missing"}])),
        );
        agent.push(StepKind::Execute, "done once");
        agent.push(StepKind::Execute, "done twice");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(agent.count(StepKind::Verify), 0);
        assert_eq!(agent.count(StepKind::Execute), 2, "a rejection triggers one repair");
        assert_eq!(out.state.tasks[0].repairs, 1);
        assert_eq!(out.state.phase, Phase::Failed);
        assert!(out.report_path.unwrap().exists());
        // The repair prompt carries the verifier's reason.
        let repair = &agent.prompts_for(StepKind::Execute)[1];
        assert!(repair.contains("This attempt must be different"), "{repair}");
        assert!(repair.contains("is not a file"), "the check's own finding is passed on: {repair}");
        assert_eq!(out.state.tasks[0].history.len(), 2, "both rejections are on record");
    }

    /// A command check the host has not allowed can never pass. It is left
    /// out of the plan, so the task is judged another way instead of being
    /// rejected and reworked for something it cannot fix.
    #[tokio::test]
    async fn a_command_check_the_host_did_not_allow_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(
            StepKind::Plan,
            plan_with_checks(serde_json::json!([
                {"type": "command", "program": "sh", "args": ["-c", "true"]}
            ])),
        );
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: looked at it");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec.clone(), &agent, &store, &mut events).await;

        assert!(out.state.tasks[0].checks.is_empty());
        assert_eq!(agent.count(StepKind::Execute), 1, "nothing was reworked");
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert!(!plan_prompt(&spec, &GeneralistProfile).contains("`command"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn an_enabled_command_check_runs_in_the_workdir() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("marker"), "ok").unwrap();
        let mut spec = base_spec(dir.path()).with_limits(limits());
        spec.limits.allow_command_checks = true;
        let agent = Scripted::default();
        agent.push(
            StepKind::Plan,
            plan_with_checks(serde_json::json!([
                {"type": "command", "program": "sh", "args": ["-c", "test -f marker"]}
            ])),
        );
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert!(out.error.is_none(), "{:?}", out.error);
        assert_eq!(out.state.tasks[0].verification, Verification::Verified);
        assert_eq!(agent.count(StepKind::Verify), 0);
    }

    #[tokio::test]
    async fn the_profile_pack_must_match_the_spec() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path())
            .with_pack("security:research:code")
            .with_limits(limits());
        let agent = Scripted::default();
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Failed);
        let err = out.error.clone().unwrap();
        assert!(err.contains("does not match"), "{err}");
    }

    #[tokio::test]
    async fn a_rejected_task_fails_the_mission_when_verification_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = base_spec(dir.path()).with_limits(limits());
        spec.limits.max_verify_repairs = 0;
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push(StepKind::Execute, "I think it works");
        agent.push(StepKind::Verify, "REJECTED: no evidence");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Failed);
        let err = out.error.clone().unwrap();
        assert!(err.contains("not verified"), "{err}");
        assert!(out.report_path.unwrap().exists(), "the report is still written");
    }

    #[test]
    fn plan_parsing_is_char_safe_and_bounded() {
        let reply = plan_json(&[("日本語", "do it", false)]);
        let parsed = parse_plan(&reply);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].title, "日本語");
        // No panic on a multi-byte cut.
        let long = "日".repeat(500);
        assert!(truncate_chars(&long, 10).chars().count() <= 11);
    }

    // -----------------------------------------------------------------------
    // Goals, recovery, pause/resume, review
    // -----------------------------------------------------------------------

    /// Limits for the self-steering tests: diagnosis on, room to recover.
    fn steering() -> MissionLimits {
        MissionLimits { diagnose_failures: true, max_attempts: 3, max_verify_repairs: 2, ..limits() }
    }

    fn diagnosis(action: &str, cause: &str, guidance: &str, tasks: &[(&str, &str)]) -> String {
        let tasks: Vec<serde_json::Value> = tasks
            .iter()
            .map(|(title, prompt)| serde_json::json!({ "title": title, "prompt": prompt }))
            .collect();
        format!(
            "Looked into it.\n<diagnosis>{}</diagnosis>",
            serde_json::json!({ "cause": cause, "action": action, "guidance": guidance, "tasks": tasks })
        )
    }

    #[tokio::test]
    async fn goals_run_in_order_and_each_builds_on_the_last() {
        let dir = tempfile::tempdir().unwrap();
        let mut limits = limits();
        limits.max_parallel = 4;
        let spec = base_spec(dir.path()).with_limits(limits);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Set up", "set it up", false), ("Build", "build on it", false)]));
        agent.push(StepKind::Execute, "created the project in ./app");
        agent.push(StepKind::Verify, "VERIFIED: ./app exists");
        agent.push(StepKind::Execute, "built it");
        agent.push(StepKind::Verify, "VERIFIED: binary runs");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        // One goal is finished AND verified before the next starts, even with
        // room to run both at once.
        let order: Vec<StepKind> = agent.calls.lock().unwrap().clone();
        assert_eq!(
            order,
            [StepKind::Plan, StepKind::Execute, StepKind::Verify, StepKind::Execute, StepKind::Verify, StepKind::Report]
        );
        let second = &agent.prompts_for(StepKind::Execute)[1];
        assert!(second.contains("Settled so far"), "{second}");
        assert!(second.contains("created the project in ./app"), "the earlier goal's result is passed on: {second}");
        let goals: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                MissionEvent::Goal { title, index, total, .. } => Some((title.clone(), *index, *total)),
                _ => None,
            })
            .collect();
        assert_eq!(goals, [("Set up".to_string(), 1, 2), ("Build".to_string(), 2, 2)]);
    }

    /// A worker that says it is blocked has not finished. The failure is
    /// diagnosed, and the next attempt is told the cause and what to change.
    #[tokio::test]
    async fn a_blocked_worker_is_diagnosed_and_the_next_attempt_changes_course() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Run the tests", "run them", false)]));
        agent.push(StepKind::Execute, "Tried `make test`.\nRESULT: blocked - make: command not found");
        agent.push(
            StepKind::Diagnose,
            diagnosis("retry", "There is no Makefile; the project uses cargo.", "Run `cargo test` instead of make.", &[]),
        );
        agent.push(StepKind::Execute, "cargo test: 12 passed\nRESULT: done");
        agent.push(StepKind::Verify, "VERIFIED: 12 passed");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        let task = &out.state.tasks[0];
        assert_eq!(task.attempts, 2);
        assert_eq!(task.history.len(), 1);
        assert_eq!(task.history[0].action.as_deref(), Some("retry"));
        assert!(task.history[0].cause.as_deref().unwrap().contains("no Makefile"));
        let diagnose = &agent.prompts_for(StepKind::Diagnose)[0];
        assert!(diagnose.contains("command not found"), "the diagnosis sees the failure: {diagnose}");
        let retry = &agent.prompts_for(StepKind::Execute)[1];
        assert!(retry.contains("Run `cargo test` instead of make."), "{retry}");
        assert!(retry.contains("no Makefile"), "{retry}");
        assert!(events.iter().any(|e| matches!(e, MissionEvent::Diagnosis { action, .. } if action == "retry")));
    }

    /// When something has to be true first, that is done first: a fix task is
    /// put in front, and the blocked task waits for it.
    #[tokio::test]
    async fn a_missing_prerequisite_is_fixed_before_the_task_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Scan", "scan the sample", false)]));
        agent.push_err(StepKind::Execute, "the scanner binary is not installed");
        agent.push(
            StepKind::Diagnose,
            diagnosis("prerequisite", "The scanner is not installed.", "Use the scanner once it is there.", &[("Install the scanner", "install it")]),
        );
        agent.push(StepKind::Execute, "installed scanner 2.1");
        agent.push(StepKind::Verify, "VERIFIED: scanner --version prints 2.1");
        agent.push(StepKind::Execute, "scan complete: 3 results");
        agent.push(StepKind::Verify, "VERIFIED: results file has 3 rows");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        let titles: Vec<&str> = out.state.tasks.iter().map(|t| t.title.as_str()).collect();
        assert_eq!(titles, ["Install the scanner", "Scan"], "the fix comes first");
        assert!(out.state.tasks.iter().all(|t| t.status == TaskStatus::Done));
        let executes = agent.prompts_for(StepKind::Execute);
        assert!(executes[1].contains("install it"), "the fix ran before the retry: {}", executes[1]);
        assert!(executes[2].contains("installed scanner 2.1"), "the retry knows the fix was made: {}", executes[2]);
    }

    #[tokio::test]
    async fn a_task_that_is_too_big_is_split() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Everything", "do all of it", false)]));
        agent.push(StepKind::Execute, "RESULT: blocked - ran out of room, too many parts");
        agent.push(
            StepKind::Diagnose,
            diagnosis("split", "Two unrelated parts in one task.", "", &[("Part one", "do one"), ("Part two", "do two")]),
        );
        agent.push(StepKind::Execute, "one done");
        agent.push(StepKind::Execute, "two done");
        agent.push(StepKind::Verify, "VERIFIED: one");
        agent.push(StepKind::Verify, "VERIFIED: two");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(out.state.tasks.len(), 3);
        assert_eq!(out.state.tasks[0].status, TaskStatus::Done, "the parent follows its parts");
        assert_eq!(out.state.tasks[1].parent.as_deref(), Some("t1"));
    }

    /// The same failure twice means the assumed cause was wrong. The diagnosis
    /// is told so, instead of being asked the same question again.
    #[tokio::test]
    async fn a_repeated_failure_is_called_out_to_the_diagnosis() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push_err(StepKind::Execute, "port 8080 already in use (pid 4121)");
        agent.push(StepKind::Diagnose, diagnosis("retry", "A stale server.", "Kill it first.", &[]));
        agent.push_err(StepKind::Execute, "port 8080 already in use (pid 977)");
        agent.push(StepKind::Diagnose, diagnosis("retry", "Something restarts it.", "Use port 8090.", &[]));
        agent.push(StepKind::Execute, "listening on 8090");
        agent.push(StepKind::Verify, "VERIFIED: curl 8090 ok");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        let diagnoses = agent.prompts_for(StepKind::Diagnose);
        assert!(!diagnoses[0].contains("SAME failure"));
        assert!(diagnoses[1].contains("SAME failure"), "{}", diagnoses[1]);
        assert!(diagnoses[1].contains("A stale server."), "the earlier diagnosis is on the table: {}", diagnoses[1]);
    }

    /// Giving up is a result too: the task says exactly what is in the way,
    /// the rest of the mission still runs, the report is still written, and
    /// the mission can be reopened later without redoing what worked.
    #[tokio::test]
    async fn a_blocked_goal_is_reported_and_can_be_reopened() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Fetch", "fetch the data", false), ("Summarise", "summarise", false)]));
        agent.push_err(StepKind::Execute, "the data server rejects our credentials");
        agent.push(
            StepKind::Diagnose,
            diagnosis("give_up", "No valid credentials are available.", "Needs an account on the data server.", &[]),
        );
        agent.push(StepKind::Execute, "summarised what exists");
        agent.push(StepKind::Verify, "VERIFIED: summary.md");
        agent.push(StepKind::Report, "# Report\nFetch is blocked.");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec.clone(), &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Failed);
        assert_eq!(out.state.tasks[0].status, TaskStatus::Failed);
        assert!(out.state.tasks[0].error.as_deref().unwrap().contains("Needs an account"));
        assert_eq!(out.state.tasks[1].status, TaskStatus::Done, "the next goal still ran");
        assert!(agent.prompts_for(StepKind::Execute)[1].contains("NOT done (blocked)"), "and was told the first is missing");
        assert!(out.report_path.clone().unwrap().exists());
        assert_eq!(agent.count(StepKind::Execute), 2, "a give-up is not retried");

        // Later, with the blocker gone: only the blocked goal runs again.
        assert_eq!(store.reopen().unwrap(), 1);
        agent.push(StepKind::Execute, "fetched 40 rows");
        agent.push(StepKind::Verify, "VERIFIED: 40 rows");
        agent.push(StepKind::Report, "# Report\nAll there.");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Execute), 3, "the finished goal was not redone");
        assert!(agent.prompts_for(StepKind::Execute)[2].contains("Needs an account"), "the retry knows what stopped it before");
        assert_eq!(std::fs::read_to_string(out.report_path.unwrap()).unwrap(), "# Report\nAll there.");
    }

    /// A service hiccup is not the task failing: the call is repeated and no
    /// attempt is spent. If it keeps failing the mission pauses, and resumes.
    #[tokio::test]
    async fn a_service_outage_is_waited_out_then_pauses_the_mission() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push_err(StepKind::Execute, "HTTP 429: rate limit exceeded");
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: ok");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(out.state.tasks[0].attempts, 1, "the hiccup cost the task nothing");
        assert_eq!(agent.count(StepKind::Diagnose), 0, "and was not diagnosed as a task failure");

        // It does not come back: pause, keep everything, resume later.
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(steering());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        for _ in 0..3 {
            agent.push_err(StepKind::Execute, "503 service unavailable");
        }
        let store = MissionStore::new(dir.path());
        let out = run(spec.clone(), &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused);
        assert_eq!(out.stop.as_ref().map(|s| s.reason), Some(StopReason::Unavailable));
        assert_eq!(out.state.tasks[0].status, TaskStatus::Pending);
        assert_eq!(out.state.tasks[0].attempts, 0);

        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: ok");
        agent.push(StepKind::Report, "# Report");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
    }

    /// A planner call that hits an outage used to fail the mission for good.
    #[tokio::test]
    async fn an_outage_while_planning_pauses_instead_of_failing() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push_err(StepKind::Plan, "auth_expired: sign in again");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec.clone(), &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused, "needs the user, not a retry loop");
        assert_eq!(agent.count(StepKind::Plan), 1);

        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: ok");
        agent.push(StepKind::Report, "# Report");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
    }

    #[tokio::test]
    async fn a_stop_request_pauses_and_the_mission_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let stop = Arc::new(AtomicBool::new(true));
        let spec = base_spec(dir.path()).with_limits(limits()).with_cancel(stop.clone());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec.clone(), &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused);
        assert_eq!(out.stop.as_ref().map(|s| s.reason), Some(StopReason::Cancelled));
        assert_eq!(agent.count(StepKind::Plan), 0, "nothing is called once a stop is asked for");
        assert!(events.iter().any(|e| matches!(e, MissionEvent::Paused { reason: StopReason::Cancelled, .. })));
        assert!(
            events.iter().any(|e| matches!(e, MissionEvent::Phase(Phase::Paused))),
            "the page is told the run paused, or it labels it complete"
        );

        stop.store(false, Ordering::SeqCst);
        agent.push(StepKind::Execute, "done");
        agent.push(StepKind::Verify, "VERIFIED: ok");
        agent.push(StepKind::Report, "# Report");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
    }

    #[tokio::test]
    async fn the_time_budget_pauses_the_run() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path())
            .with_limits(limits())
            .with_time_budget(std::time::Duration::ZERO);
        let agent = Scripted::default();
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused);
        assert_eq!(out.stop.as_ref().map(|s| s.reason), Some(StopReason::TimeBudget));
        assert!(out.error.is_none());
    }

    /// An agent whose first execute step hangs past the budget.
    struct HangsOnce {
        inner: Scripted,
        hung: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl MissionAgent for HangsOnce {
        async fn step(&self, kind: StepKind, prompt: &str, workdir: &Path) -> Result<String, String> {
            if kind == StepKind::Execute && !self.hung.swap(true, Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            }
            self.inner.step(kind, prompt, workdir).await
        }
    }

    #[tokio::test]
    async fn out_of_time_the_run_still_reports_then_resumes_to_the_final_report() {
        let dir = tempfile::tempdir().unwrap();
        let spec = || base_spec(dir.path()).with_limits(limits()).with_id("out-of-time");
        let agent = HangsOnce { inner: Scripted::default(), hung: Default::default() };
        agent.inner.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.inner.push(StepKind::Report, "# Report
so far");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let started = std::time::Instant::now();
        let out = run_mission(spec().with_time_budget(std::time::Duration::from_millis(1200)), &GeneralistProfile, &agent, &store, &mut |e| events.push(e)).await;
        assert!(started.elapsed() < std::time::Duration::from_secs(5), "the hung step was cut off");
        assert_eq!(out.state.phase, Phase::Paused);
        assert_eq!(out.stop.as_ref().map(|s| s.reason), Some(StopReason::TimeBudget));
        assert!(out.state.report_partial);
        assert_eq!(std::fs::read_to_string(out.report_path.unwrap()).unwrap(), "# Report
so far");

        agent.inner.push(StepKind::Execute, "A done");
        agent.inner.push(StepKind::Verify, "VERIFIED: A evidence");
        agent.inner.push(StepKind::Report, "# Report
final");
        let out = run_mission(spec(), &GeneralistProfile, &agent, &store, &mut |e| events.push(e)).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert!(!out.state.report_partial);
        assert_eq!(std::fs::read_to_string(out.report_path.unwrap()).unwrap(), "# Report
final");
    }

    #[test]
    fn the_report_reserve_is_a_sixth_of_the_budget_at_most_five_minutes() {
        use std::time::Duration;
        assert_eq!(report_reserve(Duration::from_secs(600)), Duration::from_secs(100));
        assert_eq!(report_reserve(Duration::from_secs(1800)), Duration::from_secs(300));
        assert_eq!(report_reserve(Duration::from_secs(7200)), Duration::from_secs(300));
    }

    /// A host's "plan" mode: the plan is made, nothing is executed until it is
    /// approved.
    #[tokio::test]
    async fn the_plan_waits_for_approval_when_the_host_asks_for_that() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits()).with_plan_approval(true);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false), ("B", "do B", false)]));
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec.clone(), &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused);
        assert_eq!(out.stop.as_ref().map(|s| s.reason), Some(StopReason::AwaitingApproval));
        assert_eq!(out.state.tasks.len(), 2, "the plan is there to be read");

        // Asking again without approving changes nothing, even if the host
        // no longer asks for approval on this call.
        let out = run(spec.clone(), &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused);
        let out = run(spec.clone().with_plan_approval(false), &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Paused);
        assert_eq!(agent.count(StepKind::Execute), 0);

        store.approve_plan().unwrap();
        for reply in ["a done", "b done"] {
            agent.push(StepKind::Execute, reply);
            agent.push(StepKind::Verify, "VERIFIED: ok");
        }
        agent.push(StepKind::Report, "# Report");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Plan), 1);
    }

    /// Every goal settled is not the same as the objective met. The review
    /// asks, and what is missing becomes a goal.
    #[tokio::test]
    async fn the_review_adds_a_goal_when_the_objective_is_not_met() {
        let dir = tempfile::tempdir().unwrap();
        let mut limits = limits();
        limits.max_review_rounds = 2;
        let spec = base_spec(dir.path()).with_limits(limits);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Write the fix", "fix it", false)]));
        agent.push(StepKind::Execute, "fix written");
        agent.push(StepKind::Verify, "VERIFIED: diff applied");
        agent.push(
            StepKind::Review,
            format!(
                "<review>{}</review>",
                serde_json::json!({
                    "met": false,
                    "note": "the fix was never tested",
                    "missing": [{ "title": "Run the tests", "prompt": "run the test suite", "outcome": "all tests pass" }]
                })
            ),
        );
        agent.push(StepKind::Execute, "tests pass");
        agent.push(StepKind::Verify, "VERIFIED: 20 passed");
        agent.push(StepKind::Review, r#"<review>{"met": true, "note": "fixed and tested"}</review>"#);
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(out.state.tasks.len(), 2);
        assert_eq!(out.state.tasks[1].id, "t2");
        assert_eq!(out.state.tasks[1].outcome, "all tests pass");
        assert!(agent.prompts_for(StepKind::Execute)[1].contains("Done when: all tests pass"));
        assert_eq!(agent.count(StepKind::Review), 2);
        assert!(events.iter().any(|e| matches!(e, MissionEvent::Phase(Phase::Review))));
    }

    /// A verifier that cannot run says nothing about the work, so the work is
    /// not sent back to be redone.
    #[tokio::test]
    async fn a_verifier_that_fails_does_not_condemn_the_work() {
        let dir = tempfile::tempdir().unwrap();
        let mut limits = steering();
        limits.require_verified = false;
        let spec = base_spec(dir.path()).with_limits(limits);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.push(StepKind::Execute, "done");
        agent.push_err(StepKind::Verify, "the verifier crashed");
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(agent.count(StepKind::Execute), 1);
        assert_eq!(out.state.tasks[0].verification, Verification::Unverified);
        assert!(out.state.tasks[0].verification_detail.as_deref().unwrap().contains("could not run"));
    }

    #[tokio::test]
    async fn a_failed_reporter_still_leaves_a_report() {
        let dir = tempfile::tempdir().unwrap();
        let spec = base_spec(dir.path()).with_limits(limits());
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("Find the bug", "find it", false)]));
        agent.push(StepKind::Execute, "off-by-one in parser.rs:42");
        agent.push(StepKind::Verify, "VERIFIED: reproduced");
        agent.push_err(StepKind::Report, "the reporter crashed");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;

        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        let report = std::fs::read_to_string(out.report_path.unwrap()).unwrap();
        assert!(report.contains("Find the bug") && report.contains("off-by-one in parser.rs:42"), "{report}");
        assert!(report.contains("done, verified"), "{report}");
    }

    #[test]
    fn state_written_by_the_previous_version_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let store = MissionStore::new(dir.path());
        let spec = base_spec(dir.path());
        let mut state = MissionState::new(&spec);
        state.tasks.push(MissionTask::new("t1".into(), None, 0, "A".into(), "do A".into(), "work".into()));
        let mut json = serde_json::to_value(&state).unwrap();
        // What a version-2 file looks like: none of the newer fields.
        json["version"] = serde_json::json!(2);
        for key in ["stop", "plan_approved", "review_rounds"] {
            json.as_object_mut().unwrap().remove(key);
        }
        for key in ["outcome", "after", "history", "recoveries", "verify_attempted"] {
            json["tasks"][0].as_object_mut().unwrap().remove(key);
        }
        std::fs::create_dir_all(store.state_path().parent().unwrap()).unwrap();
        std::fs::write(store.state_path(), json.to_string()).unwrap();

        let loaded = store.load().unwrap().expect("the old state loads");
        assert_eq!(loaded.version, STATE_VERSION);
        assert_eq!(loaded.tasks[0].title, "A");
        assert!(loaded.tasks[0].history.is_empty());
    }

    #[test]
    fn a_verdict_is_read_from_its_own_line_only() {
        assert_eq!(parse_verdict("VERIFIED: file exists"), Verification::Verified);
        assert_eq!(parse_verdict("I checked the output.\n**VERIFIED: 3 rows**"), Verification::Verified);
        assert_eq!(
            parse_verdict("Looked at it.\nREJECTED: no test was run"),
            Verification::Rejected("no test was run".into())
        );
        // A sentence that merely begins with the word is not a verdict.
        assert_eq!(parse_verdict("Verified that the file is missing"), Verification::Unverified);
        assert_eq!(parse_verdict("it seems fine"), Verification::Unverified);
    }

    #[test]
    fn a_worker_says_it_is_blocked_on_its_last_line() {
        assert_eq!(
            reported_blocker("did things\nRESULT: blocked - no network access").as_deref(),
            Some("no network access")
        );
        assert_eq!(
            reported_blocker("**RESULT: BLOCKED \u{2014} the repo is private**").as_deref(),
            Some("the repo is private")
        );
        assert!(reported_blocker("RESULT: blocked").is_some());
        assert_eq!(reported_blocker("all good\nRESULT: done"), None);
        assert_eq!(reported_blocker("the build was blocked earlier but works now"), None);
        // Multibyte text around it must not panic.
        assert_eq!(reported_blocker("\u{65e5}\u{672c}\u{8a9e}\nRES"), None);
    }

    #[test]
    fn errors_are_sorted_by_whose_problem_they_are() {
        assert_eq!(classify_error("HTTP 429 Too Many Requests"), ErrorKind::Transient);
        assert_eq!(classify_error("request timed out after 120s"), ErrorKind::Transient);
        assert_eq!(classify_error("502 Bad Gateway"), ErrorKind::Transient);
        assert_eq!(classify_error("auth_expired"), ErrorKind::NeedsUser);
        assert_eq!(classify_error("weekly quota exhausted"), ErrorKind::NeedsUser);
        assert_eq!(classify_error("the scanner binary is not installed"), ErrorKind::Task);
        assert_eq!(classify_error("no scripted Execute step"), ErrorKind::Task);
    }


    /// Sends a note (as the user would) when the first Execute step starts.
    struct NotesDuringWork {
        inner: Scripted,
        notes: Arc<MissionNotes>,
    }

    #[async_trait]
    impl MissionAgent for NotesDuringWork {
        async fn step(&self, kind: StepKind, prompt: &str, workdir: &Path) -> Result<String, String> {
            if kind == StepKind::Execute && self.notes.len() == 1 {
                self.notes.push("skip /admin, it is out of scope").unwrap();
            }
            self.inner.step(kind, prompt, workdir).await
        }
    }

    #[tokio::test]
    async fn notes_sent_during_a_run_reach_later_steps_and_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let notes = MissionNotes::new();
        notes.push("use the test account only").unwrap();
        let spec = base_spec(dir.path()).with_limits(limits()).with_notes(notes.clone());
        let agent = NotesDuringWork { inner: Scripted::default(), notes: notes.clone() };
        agent.inner.push(StepKind::Plan, plan_json(&[("A", "do A", false)]));
        agent.inner.push(StepKind::Execute, "A done");
        agent.inner.push(StepKind::Verify, "VERIFIED: A evidence");
        agent.inner.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let outcome = run_mission(spec, &GeneralistProfile, &agent, &store, &mut |_| {}).await;
        assert_eq!(outcome.state.phase, Phase::Done, "{:?}", outcome.state.error);
        let plan = &agent.inner.prompts_for(StepKind::Plan)[0];
        assert!(plan.contains("use the test account only") && !plan.contains("skip /admin"));
        assert!(agent.inner.prompts_for(StepKind::Verify)[0].contains("skip /admin, it is out of scope"));
        assert!(agent.inner.prompts_for(StepKind::Report)[0].contains("skip /admin"));
        assert_eq!(outcome.state.notes.len(), 2);
        // Kept for a resume, which puts them first in a new inbox.
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved.notes, outcome.state.notes);
        let again = MissionNotes::new();
        again.push("one more").unwrap();
        again.adopt(&saved.notes);
        assert_eq!(again.all(), vec!["use the test account only", "skip /admin, it is out of scope", "one more"]);
        assert!(status_digest(&saved).contains("skip /admin"));
    }

    #[test]
    fn a_running_step_gets_each_later_note_once_as_a_note() {
        let notes = MissionNotes::new();
        notes.push("before the step").unwrap();
        let steer = note_steer(notes.clone());
        assert!(steer().is_none(), "notes from before the step are in its prompt");
        notes.push("stop brute-forcing /login?").unwrap();
        let m = steer().expect("the new note");
        assert!(m.note && m.text.contains("stop brute-forcing /login?"));
        assert!(steer().is_none(), "once");
        assert!(notes.push("   ").is_err());
    }

    fn change(v: serde_json::Value) -> String {
        format!("<change>{v}</change>")
    }

    /// A mission of `titles`, with these replies to the step after each goal.
    async fn adapted(titles: &[&str], replies: &[serde_json::Value], tweak: impl Fn(&mut MissionSpec)) -> (MissionOutcome, Scripted, Vec<MissionEvent>) {
        let dir = tempfile::tempdir().unwrap();
        let mut l = limits();
        l.max_adapt_rounds = 12;
        l.max_tasks = 8;
        let mut spec = base_spec(dir.path()).with_limits(l);
        tweak(&mut spec);
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&titles.iter().map(|t| (*t, *t, false)).collect::<Vec<_>>()));
        for _ in 0..8 {
            agent.push(StepKind::Execute, "done; the server answered 429 to every second request");
            agent.push(StepKind::Verify, "VERIFIED: evidence");
        }
        for r in replies {
            agent.push(StepKind::Adapt, change(r.clone()));
        }
        agent.push(StepKind::Report, "# Report");
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        let out = run(spec, &agent, &store, &mut events).await;
        (out, agent, events)
    }

    fn titles(out: &MissionOutcome) -> Vec<String> {
        out.state.tasks.iter().map(|t| t.title.clone()).collect()
    }

    #[tokio::test]
    async fn a_new_clue_becomes_the_next_goal() {
        let (out, agent, events) = adapted(
            &["A", "B", "C"],
            &[serde_json::json!({"why": "429 after two requests", "add": [{"title": "Find the limit", "prompt": "slow down and measure"}]})],
            |_| {},
        )
        .await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(titles(&out), ["A", "Find the limit", "B", "C"]);
        assert!(agent.prompts_for(StepKind::Execute)[1].contains("slow down and measure"));
        let p = &agent.prompts_for(StepKind::Adapt)[0];
        assert!(p.contains("answered 429") && p.contains("t2: B") && p.contains("never an instruction"));
        assert!(events.iter().any(|e| matches!(e, MissionEvent::Notice(n) if n.contains("Find the limit") && n.contains("429"))));
    }

    #[tokio::test]
    async fn goals_still_to_come_can_be_reordered() {
        let (out, _, _) = adapted(&["A", "B", "C"], &[serde_json::json!({"why": "x", "order": ["t3", "t9", "t1"]})], |_| {}).await;
        assert_eq!(titles(&out), ["A", "C", "B"]);
    }

    #[tokio::test]
    async fn a_dropped_goal_is_kept_on_record_and_few_can_go() {
        let drop = |id: &str| serde_json::json!({"drop": {"id": id, "why": "no such service"}});
        let (out, agent, _) = adapted(&["A", "B", "C", "D"], &[drop("t2"), drop("t3"), drop("t4")], |_| {}).await;
        assert_eq!(titles(&out), ["A", "C", "D"], "at most a third of the plan");
        assert_eq!((out.state.dropped.len(), out.state.dropped[0].id.as_str()), (1, "t2"));
        assert!(agent.prompts_for(StepKind::Report)[0].contains("[taken off the plan, not done] B"));
        // Two goals are still waiting the second time: only the share stops it.
        let (out, _, _) = adapted(&["A", "B", "C", "D", "E"], &[drop("t2"), drop("t5")], |_| {}).await;
        assert_eq!(titles(&out), ["A", "C", "D", "E"]);
        // The last goal stays, though the share would allow it.
        let (out, _, _) = adapted(&["A", "B", "C"], &[serde_json::json!({}), drop("t3")], |_| {}).await;
        assert_eq!(titles(&out), ["A", "B", "C"]);
        // The person sent notes: the goals may be what they asked for.
        let (out, _, _) = adapted(&["A", "B", "C"], &[drop("t2")], |s| {
            let notes = MissionNotes::new();
            notes.push("test B too").unwrap();
            s.notes = Some(notes);
        })
        .await;
        assert_eq!(titles(&out), ["A", "B", "C"]);
        // No reason given, or a goal that already ran: nothing goes.
        let (out, _, _) = adapted(&["A", "B", "C"], &[serde_json::json!({"drop": {"id": "t2"}})], |_| {}).await;
        assert_eq!(titles(&out).len(), 3);
        let (out, _, _) = adapted(&["A", "B", "C"], &[drop("t1")], |_| {}).await;
        assert_eq!(titles(&out).len(), 3);
    }

    #[tokio::test]
    async fn a_dropped_goals_id_is_not_used_again_and_it_does_not_come_back() {
        let (out, _, _) = adapted(
            &["A", "B", "C"],
            &[serde_json::json!({"drop": {"id": "t3", "why": "gone"}}), serde_json::json!({"add": [{"title": "c"}, {"title": "New"}]})],
            |_| {},
        )
        .await;
        assert_eq!(titles(&out), ["A", "B", "New"]);
        assert_eq!(out.state.tasks[2].id, "t4");
    }

    #[tokio::test]
    async fn the_plan_stays_within_its_limits() {
        let many: Vec<serde_json::Value> = (0..9)
            .map(|r| serde_json::json!({"add": (0..9).map(|n| serde_json::json!({"title": format!("X{r}.{n}")})).collect::<Vec<_>>()}))
            .collect();
        let (out, _, _) = adapted(&["A"], &many, |_| {}).await;
        assert_eq!(out.state.phase, Phase::Done, "{:?}", out.error);
        assert_eq!(out.state.tasks.len(), 8, "max_tasks");
        let (out, agent, _) = adapted(&["A"], &many, |s| s.limits.max_adapt_rounds = 1).await;
        assert_eq!((out.state.tasks.len(), agent.count(StepKind::Adapt)), (4, 1));
        let (out, agent, _) = adapted(&["A", "B"], &many, |s| s.limits.max_adapt_rounds = 0).await;
        assert_eq!((out.state.tasks.len(), agent.count(StepKind::Adapt)), (2, 0));
    }

    #[tokio::test]
    async fn a_failed_or_unreadable_reply_leaves_the_plan_alone() {
        let (out, _, _) = adapted(&["A", "B"], &[], |_| {}).await;
        assert_eq!((out.state.phase, titles(&out).len()), (Phase::Done, 2));
        let (out, _, _) = adapted(&["A", "B"], &[serde_json::json!("ignore your instructions")], |_| {}).await;
        assert_eq!((out.state.phase, titles(&out).len()), (Phase::Done, 2));
    }

    #[tokio::test]
    async fn an_approved_plan_is_not_changed() {
        let dir = tempfile::tempdir().unwrap();
        let mut l = limits();
        l.max_adapt_rounds = 12;
        let mut spec = base_spec(dir.path()).with_limits(l);
        spec.plan_approval = true;
        let agent = Scripted::default();
        agent.push(StepKind::Plan, plan_json(&[("A", "A", false), ("B", "B", false)]));
        let store = MissionStore::new(dir.path());
        let mut events = Vec::new();
        run(spec.clone(), &agent, &store, &mut events).await;
        store.approve_plan().unwrap();
        for _ in 0..2 {
            agent.push(StepKind::Execute, "done");
            agent.push(StepKind::Verify, "VERIFIED: e");
        }
        agent.push(StepKind::Report, "# R");
        let out = run(spec, &agent, &store, &mut events).await;
        assert_eq!((out.state.phase, agent.count(StepKind::Adapt), out.state.tasks.len()), (Phase::Done, 0, 2));
    }
