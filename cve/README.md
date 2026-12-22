# Critical CVE checks

Finds critical CVEs that affect Ubuntu and Debian, publishes a check for each one, and runs those checks on an AWX inventory after someone approves them.

```
CVE - sync definitions (daily)        CVE - approve and check             CVE - check hosts
Canonical + Debian feeds         ->   waits for your approval        ->   compares installed packages
-> `cve-definitions` branch           (link to the exact changes)         with the fixed versions
```

The check is one read-only playbook, `playbook-CVE-check.yml`, that takes a CVE as input. Each CVE is a small data file on the `cve-definitions` branch. It runs `dpkg-query` and `dpkg --compare-versions`, changes nothing and needs no root.

"Critical" means a CVSS score of 9.0 or higher, or rated critical by Canonical. The sync covers CVEs published in the last 120 days (`lookback_days`) and keeps older definitions current once they are in.

## Setup

You need an existing AWX inventory and machine credential, and outbound HTTPS from AWX jobs to `github.com` and `security-tracker.debian.org`.

1. **Protect `master`**: repository Settings > Rules > Rulesets. Target `master`, require a pull request, block force pushes, and leave the bypass list empty. The token in step 2 can write to this repository, and AWX runs these playbooks on your servers, many of them as root. With the ruleset, a leaked token cannot change them. The token acts as you, so a bypass for yourself would also apply to the token.
2. **Create a token**: GitHub Settings > Developer settings > Fine-grained tokens. Allow only this repository, with *Contents: Read and write* and nothing else.
3. **Export the root CA** if a firewall inspects TLS from the AWX nodes, and set `extra_ca_file` to that PEM file. AWX jobs run in containers that do not have the CA of the host. Skip this if the downloads are on a no-decrypt rule.
4. **Create the AWX objects** from Linux or WSL, as an AWX administrator:

   ```bash
   ansible-galaxy collection install awx.awx:==24.6.1
   cp cve/setup_vars.example.yml cve/setup_vars.yml      # fill in inventory and credential
   export CONTROLLER_HOST=https://awx.example.com CONTROLLER_USERNAME=... 
   read -rs CONTROLLER_PASSWORD && export CONTROLLER_PASSWORD
   read -rs CVE_GITHUB_TOKEN && export CVE_GITHUB_TOKEN
   read -rs CVE_BOT_PASSWORD && export CVE_BOT_PASSWORD      # choose a new one
   ansible-playbook playbook-CVE-setupAWX.yml -e @cve/setup_vars.yml
   ```

5. **Launch `CVE - sync definitions`** once. It takes about 5 minutes, then a workflow waits for your approval.
6. For the first check, launch `CVE - check hosts` yourself with a limit of one or two hosts. Approve the workflow when you are happy with the result.
7. Set `schedule_enabled: true` and run the setup again to turn on the daily sync.

## Reading the results

| Status | Meaning |
|---|---|
| `update_available` | A fixed package can be installed now |
| `reboot_required` | The fixed kernel is installed but not running |
| `pro_required` | The fix is only published for Ubuntu Pro |
| `no_fix` | Vulnerable, and no fixed package exists yet |
| could not be judged | Custom or container kernel, or a FIPS build without FIPS data |

Hosts with `update_available` or `reboot_required` show as failed in AWX. Set `fail_on_findings: false` in the template's variables to change that. Unreachable hosts are listed as NOT CHECKED.

## Security design

- The GitHub token can write to this repository only. The sync writes data to `cve-definitions`, never to `master`, and the check validates that data before using it.
- An approval covers one exact commit. Later pushes cannot change what was approved.
- The sync job signs in to AWX as `cve-sync-bot`, which can start the approval workflow and nothing else. It cannot approve or run checks.
- Host names and results stay in AWX. Nothing about your servers is published.
- AWX does not pull new code by itself. After merging to `master`, sync the `CVE checks` project.

## Limits

- It checks packages installed with `apt`/`dpkg`. Snaps, containers, pip/npm packages and software installed by hand are not covered.
- Releases without current security data, such as Debian 11, are reported as not checked.
- It compares versions. It does not test whether a vulnerability is reachable or mitigated, for example by Livepatch.
- Debian checks cover CVEs that also appear in Canonical's data.
- If the sync publishes definitions but cannot start the workflow, the job fails and does not ask again for those CVEs. Launch `CVE - check hosts` with `all`.

## Tests

`python3 -m unittest discover cve/tests` (needs git, dpkg and ansible-core)

`cve/scripts/vendor/cvss` is an unmodified copy of Red Hat's [cvss](https://pypi.org/project/cvss/) 3.6 library, without its command-line script (LGPLv3+, licence included).
