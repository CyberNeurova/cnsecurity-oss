"""Per-function signals: how a function relates to attacker data.

Central home for the regexes that were duplicated across every recon script, plus
`extract_signals()` which scores a single function's decompiled-C body.

Signal vocabulary (all heuristic, tuned for Samsung NDK/Ghidra output):
  raw    raw dangerous-copy calls (memcpy/strcpy/sprintf/...) -- the bug class we hunt
  chk    __*_chk FORTIFY calls -- hardened; discounts `raw`
  loops  do/while/for -- proxy for open-coded copy loops
  is_source  function ingests attacker content (JNI entry / Parse* / Decode* / ...)
  is_entry   function is an external-input boundary (subset of source, used as a
             chain terminator when walking UP to "who can reach this")
"""
import re

# a called identifier in decompiled C: `ident(`
CALL = re.compile(r"\b([A-Za-z_]\w{2,})\s*\(")

# external-input boundary -- where a caller chain "tops out" (attacker can reach here)
ENTRY = re.compile(r"(Java_|IpcRx|OnIncoming|On\w*Noti|JNI_OnLoad|^main$)")

# data SOURCE: a function that ingests attacker content (superset of ENTRY).
# Covers userspace parsers AND kernel ingress (ioctl/write/store handlers).
SOURCE = re.compile(
    r"(Java_|IpcRx|OnIncoming|On.*(Msg|Sip|Received|Noti)|Parse|Decode|"
    r"Deserialize|Unpack|Recv|Read[A-Z]|Handle.*(Msg|Incoming|Sip)|"
    r"getContents|ProcessSip|preparse|NewInstance|nativeDecode|"
    r"_ioctl|ioctl_|_write\b|_store\b|_set_param|api_)", re.I)

# body-level ingress: the function copies attacker bytes in from userspace (kernel drivers).
# A function calling these IS a source regardless of its name.
INGRESS_BODY = re.compile(r"\b(_copy_from_user|copy_from_user|__get_user|get_user)\s*\(")

# raw, NON-fortified dangerous copy/format sinks
SINKOP = re.compile(
    r"\b(memcpy|memmove|memset|strcpy|strncpy|strcat|strncat|stpcpy|"
    r"sprintf|snprintf|vsprintf|alloca)\s*\(")

# FORTIFY-checked variants -> presence means the compiler bounded these
CHKOP = re.compile(r"__\w+_chk\s*\(")

# loop keywords (open-coded copy proxy)
LOOP = re.compile(r"\b(do|while|for)\b\s*[\({]")

# ---- lifetime / async (UAF lens) -------------------------------------------
# The overflow lenses can't see UAF/lifetime bugs (the BigWave/CVE-2025-36934 class).
# These signals let the `lifetime` lens find: an async context (timer/work/IRQ callback)
# that derefs an object a teardown frees, where the teardown does NOT *_sync-cancel the
# async work and the async deref takes no lock.
FREE_CALL = re.compile(
    r"\b(kfree|kvfree|vfree|kfree_sensitive|kzfree|kmem_cache_free|kfree_rcu|kfree_skb)\s*\(")
# arms/registers async work (timer/workqueue/IRQ/thread)
ASYNC_REG = re.compile(
    r"\b(request_irq|request_threaded_irq|devm_request_irq|devm_request_threaded_irq|"
    r"INIT_WORK|INIT_DELAYED_WORK|INIT_DEFERRABLE_WORK|queue_work|queue_work_on|"
    r"queue_delayed_work|schedule_work|schedule_delayed_work|mod_timer|add_timer|"
    r"timer_setup|setup_timer|hrtimer_start|hrtimer_init|tasklet_init|tasklet_schedule|"
    r"tasklet_hi_schedule|kthread_run|kthread_create)\s*\(")
# proper, SYNCHRONOUS teardown of async work (waits for the callback to finish)
TEARDOWN_SYNC = re.compile(
    r"\b(del_timer_sync|timer_delete_sync|cancel_work_sync|cancel_delayed_work_sync|"
    r"flush_workqueue|flush_work|flush_delayed_work|destroy_workqueue|free_irq|"
    r"devm_free_irq|hrtimer_cancel|tasklet_kill|kthread_stop)\s*\(")
# UNsynchronized teardown -- the smell. The `\s*\(` anchor excludes the *_sync variants
# (in `del_timer_sync(` the chars after `del_timer` are `_sync`, not `(`).
TEARDOWN_UNSYNC = re.compile(
    r"\b(del_timer|timer_delete|cancel_work|cancel_delayed_work)\s*\(")
# standard kernel lock acquisition in the body
LOCK_ACQ = re.compile(
    r"\b(mutex_lock|mutex_lock_interruptible|mutex_trylock|spin_lock|spin_lock_irqsave|"
    r"spin_lock_bh|spin_lock_irq|raw_spin_lock|read_lock|write_lock|down_read|down_write|"
    r"down_interruptible|down_trylock|down)\s*\(")
# async-context function NAME heuristic (timer/work/IRQ/thread callbacks)
ASYNC_CTX_NAME = re.compile(
    r"(meerkat|watchdog|_wdt\b|_worker\b|_work\b|_work_fn|_dwork|_tick\b|_timer\b|"
    r"_irq\b|_isr\b|_irq_handler|_threaded|top_half|bottom_half|_tasklet|"
    r"_callback\b|_complete\b|_handler\b)", re.I)
# teardown function NAME heuristic
TEARDOWN_NAME = re.compile(
    r"(_deinit|_release\b|_remove\b|_destroy|_close\b|_free\b|_stop\b|_disable\b|"
    r"_exit\b|_unregister|_fini\b|_shutdown\b|_teardown)", re.I)
# lock-acquire HELPER function name (driver-specific, e.g. mfc_core_get_hwlock_ctx) --
# used by the lens to decide an async ctx "takes a lock" transitively
LOCK_FN_NAME = re.compile(r"(get_hwlock|_get_lock|_lock_ctx|_acquire|_trylock|hwlock|mutex_lock|spin_lock)", re.I)


def is_entry(name: str) -> bool:
    return bool(ENTRY.search(name))


def is_source(name: str) -> bool:
    return bool(SOURCE.search(name))


def called_names(text: str) -> set:
    """All identifiers that look like calls in a function body."""
    return set(m.group(1) for m in CALL.finditer(text))


def extract_signals(name: str, text: str) -> dict:
    """Compute the per-function signal dict from its decompiled-C body."""
    body_src = bool(INGRESS_BODY.search(text))
    return {
        "raw":   len(SINKOP.findall(text)),
        "chk":   len(CHKOP.findall(text)),
        "loops": len(LOOP.findall(text)),
        "ingress": body_src,                 # calls copy_from_user/get_user (kernel ingress)
        "is_source": is_source(name) or body_src,
        "is_entry":  is_entry(name),
        # ---- lifetime / async (UAF lens) ----
        "frees":     len(FREE_CALL.findall(text)),
        "async_reg": bool(ASYNC_REG.search(text)),
        "td_sync":   bool(TEARDOWN_SYNC.search(text)),
        "td_unsync": sorted(set(m.group(1) for m in TEARDOWN_UNSYNC.finditer(text))),
        "body_lock": bool(LOCK_ACQ.search(text)),
        "async_name":    bool(ASYNC_CTX_NAME.search(name)),
        "teardown_name": bool(TEARDOWN_NAME.search(name)),
    }
