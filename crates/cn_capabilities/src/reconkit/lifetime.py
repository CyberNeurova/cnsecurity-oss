"""Lifetime / async UAF lens.

Surfaces the bug class the overflow lenses (`flow`/dataflow) cannot see: an async context
(timer / workqueue / IRQ / thread callback) that dereferences an object which a teardown path
frees, WITHOUT the teardown synchronously cancelling the async work
(`del_timer_sync`/`cancel_work_sync`/`flush_*`) and WITHOUT the async deref taking the freer's
lock. This is the BigWave / CVE-2025-36934 pattern (P0 "Pixel 0-click").

The lens is heuristic (like `flow`): it ranks WHERE to read, it does not confirm a bug. Three
ingredients, all from per-function signals (see signals.py):
  - async contexts        = ASYNC_CTX_NAME match  -> do they take a lock? (transitive, 1 hop)
  - teardown smells       = a teardown that frees, using del_timer/cancel_work (NOT *_sync),
                            or freeing while the driver arms async but no *_sync appears
  - registration sites    = where timers/work/IRQ are armed (context for the reader)

A candidate = a teardown smell co-existing with >=1 no-lock async context: the async callback
can fire on the object the teardown just freed.
"""
from .signals import LOCK_FN_NAME


def _takes_lock(g, name):
    """True if the function acquires a lock directly (std kernel lock primitive in its body)
    or by calling a lock-acquire helper (get_hwlock/_lock/acquire/mutex_lock/...), 1 hop deep."""
    f = g.funcs.get(name)
    if f and f.signals.get("body_lock"):
        return True
    for callee in g.callees.get(name, ()):
        if LOCK_FN_NAME.search(callee):
            return True
        cf = g.funcs.get(callee)
        if cf and cf.signals.get("body_lock"):
            return True
    return False


def _async_stop(g, name):
    """Effective async-teardown over the function + its DIRECT callees (depth 1): does it (or a
    callee like `*_delete_timer`) `del_timer_sync`/`cancel_work_sync`/`flush` (sync), or `del_timer`/
    `cancel_work` WITHOUT `_sync` (unsync)? Returns (sync: bool, unsync: list, via_callee: bool).
    This is the v2 fix: the real bug had `del_timer` in a callee of the teardown, not in it."""
    s = g.funcs[name].signals
    sync = bool(s.get("td_sync"))
    unsync = set(s.get("td_unsync", []))
    via = False
    for callee in g.callees.get(name, ()):
        cf = g.funcs.get(callee)
        if not cf:
            continue
        cs = cf.signals
        if cs.get("td_sync"):
            sync = True; via = True
        if cs.get("td_unsync"):
            unsync |= set(cs["td_unsync"]); via = True
    return sync, sorted(unsync), via


def analyze(g):
    """Returns (async_ctx, reg_sites, teardowns, candidates).

    async_ctx : list of (name, takes_lock)
    reg_sites : list of names that arm async work
    teardowns : list of (name, frees, eff_sync, eff_unsync[list], via_callee)   -- sync/unsync are
                EFFECTIVE (function + direct callees, depth 1)
    candidates: list of (score, teardown_name, primitive, why) ranked desc
    """
    async_ctx, reg_sites, teardowns = [], [], []
    for n, f in g.funcs.items():
        s = f.signals
        if s.get("async_name"):
            async_ctx.append((n, _takes_lock(g, n)))
        if s.get("async_reg"):
            reg_sites.append(n)
        if s.get("teardown_name") or s.get("frees"):
            sync, unsync, via = _async_stop(g, n)
            teardowns.append((n, s.get("frees", 0), sync, unsync, via))

    nolock = [n for n, lk in async_ctx if not lk]
    driver_arms_async = bool(reg_sites)

    candidates = []
    for name, frees, td_sync, td_unsync, via in teardowns:
        s = g.funcs[name].signals
        arms = s.get("async_reg", False)        # arms async in the SAME body => likely init/error-rollback
        is_td = s.get("teardown_name", False)   # named like a teardown (deinit/release/remove/...)
        vtag = " (via callee)" if via else ""
        why, score = [], 0
        if td_unsync:                            # del_timer / cancel_work (NOT *_sync) = the core smell
            if arms:                             # but it also arms async here -> probably open()/rollback
                score += 1
                why.append("uses " + "/".join(td_unsync) + vtag + " (not *_sync), but also arms async "
                           "here (likely init/rollback, lower risk)")
            elif td_sync:                        # an unsync cancel paired with a flush/_sync in the same
                score += 2                       # teardown -> the flush usually waits for the callback
                why.append("uses " + "/".join(td_unsync) + vtag + " (not *_sync), but a flush/_sync is "
                           "also present (likely mitigated)")
            else:                                # pure teardown, unsync-cancel, NO flush = the BigWave shape
                score += 4
                why.append("teardown uses " + "/".join(td_unsync) + vtag + " (not *_sync), no flush/_sync")
        if frees and is_td and not td_sync and driver_arms_async:
            score += 2                           # a named teardown that frees but never *_sync-cancels
            why.append(f"teardown frees x{frees} with no *_sync cancel (driver arms async elsewhere)")
        if score and nolock:                     # only a candidate if a no-lock async ctx can be the USE side
            score += min(len(nolock), 4)
            candidates.append((score, name, "/".join(td_unsync) or "(no-sync-cancel)", "; ".join(why)))
    candidates.sort(key=lambda r: (-r[0], r[1]))    # score desc, then name asc
    return async_ctx, reg_sites, teardowns, candidates
