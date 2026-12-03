//! Deep subdomain discovery: the request a project session runs to find every
//! name under a domain in scope. Public sources alone miss names that were
//! never in a certificate or a passive DNS feed, so this adds subfinder's
//! sources, a DNS wordlist, permutations of the names found and a zone
//! transfer check. Every result goes into the project's asset list, where the
//! scope checklist reads it.

/// The session's scope line: the domain and every name under it, DNS only.
pub fn scope(domain: &str) -> String {
    format!("{domain} and every subdomain of it (*.{domain}). DNS lookups and public sources only: no HTTP requests, port scans or attacks on the names found.")
}

/// What the session is asked to do.
pub fn request(domain: &str) -> String {
    format!(
        r#"Find every subdomain of {domain}. This is discovery only: DNS lookups and public sources. Do not send HTTP requests to the names found, scan ports or test them.

Work in a folder `discovery/` and keep every tool's output there.

1. Passive sources: `subfinder -d {domain} -all -recursive -silent -oJ -o discovery/subfinder.jsonl` (it uses any provider keys in ~/.config/subfinder/provider-config.yaml).
2. Wildcard DNS: resolve two random names, e.g. `dig +short cn-$RANDOM-x.{domain}`. If they answer, the zone has a wildcard: pass `-wd {domain}` to every dnsx command below so wildcard answers are dropped, and say so in your summary.
3. Wordlist: `dnsx -d {domain} -w /opt/wordlists/subdomains-20k.txt -silent -json -rl 200 -o discovery/brute.jsonl` (add `-wd {domain}` if step 2 found a wildcard). If that finds names and time allows, repeat with /opt/wordlists/subdomains-110k.txt.
4. Permutations of what you have: collect every name so far into discovery/known.txt, then `alterx -l discovery/known.txt -silent -limit 50000 | dnsx -silent -json -rl 200 -o discovery/permutations.jsonl` (with `-wd` if needed).
5. The zone itself: `dig NS {domain} +short`, then `dig AXFR {domain} @<each nameserver>`. A nameserver that hands over the zone is a finding (info-disclosure, medium): record it with FindingsWrite, with the command and the first lines of its answer as proof, and save the records to discovery/axfr.txt.
6. Record everything: `Assets import` each file you wrote (subfinder.jsonl, brute.jsonl, permutations.jsonl; axfr.txt with format `hosts`, if any).

If a tool or /opt/wordlists is missing, the sandbox image is older than this step: skip that step (don't download anything, the scope allows DNS and these tools only), say which one in your summary, and carry on with the others. Finish with a short summary: how many names each step found, how many were new, and whether the zone has a wildcard."#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_names_the_domain_and_stays_passive() {
        let r = request("shop.test");
        assert!(r.contains("subfinder -d shop.test") && r.contains("Assets import") && r.contains("-wd shop.test"));
        assert!(!r.contains("nmap") && !r.contains("httpx") && !r.contains("nuclei"));
        assert!(scope("shop.test").contains("*.shop.test"));
    }
}
