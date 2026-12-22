# Critical CVE checks

Finds critical CVEs that affect Ubuntu and Debian, publishes a check for each one, and runs those checks on an AWX inventory after someone approves them.

```
CVE - sync definitions (daily)        CVE - approve and check             CVE - check hosts
Canonical + Debian feeds         ->   waits for your approval        ->   compares installed packages
-> `cve-definitions` branch           (link to the exact changes)         with the fixed versions
```

The check is one read-only playbook, `playbook-CVE-check.yml`, that takes a CVE as input. Each CVE is a small data file on the `cve-definitions` branch. It runs `dpkg-query` and `dpkg --compare-versions`, changes nothing and needs no root.

"Critical" means a CVSS score of 9.8 or higher. Change `min_cvss` in the variables of `CVE - sync definitions` for another cut-off. A CVE without a score is included when Canonical rates it critical. The sync covers CVEs published in the last 120 days (`lookback_days`) and keeps older definitions current once they are in.

## Setup

You need an AWX inventory whose hosts already work with other templates, and outbound HTTPS from AWX jobs to `github.com` and `security-tracker.debian.org`. Logins stored per host in the inventory are fine; a machine credential is optional.

1. **Protect `master`**: repository Settings > Rules > Rulesets. Target `master`, require a pull request, block force pushes, and leave the bypass list empty. The token in step 2 can write to this repository, and AWX runs these playbooks on your servers, many of them as root. With the ruleset, a leaked token cannot push to `master`. Without required approvals it could still merge a pull request that is open, so do not leave those open for long. The token acts as you, so a bypass for yourself would also apply to the token.
2. **Create a token**: GitHub Settings > Developer settings > Fine-grained tokens. Allow only this repository, with *Contents: Read and write* and nothing else.
3. **Add an AWX credential** of type *Red Hat Ansible Automation Platform* with the AWX address and an administrator login. The address must work from inside a job container; with the AWX operator that is `http://awx-service.<namespace>.svc.cluster.local`.
4. **Add a job template** `CVE - setup`: this project, playbook `playbook-CVE-setupAWX.yml`, any inventory, the credential from step 3, and these variables:

   ```yaml
   github_repo: jurgen-turrekens/SeaInvestPlaybooks
   existing_project: Name of this project in AWX
   target_inventory: Name of your inventory
   target_limit: ""        # optional: a group or host pattern
   ```

   Add a survey with two required questions of type *Password*: `github_token` and `sync_bot_password` (choose a new one). Turn the survey on and launch the template.
5. **Launch `CVE - sync definitions`**. It takes about 5 minutes, then a workflow waits for your approval.
6. For the first check, launch `CVE - check hosts` yourself with a limit of one or two hosts. Approve the workflow when you are happy with the result.
7. To turn on the daily sync, enable `CVE - daily sync` under Schedules.

Only if the sync fails with a certificate error: add the root CA of your TLS-inspecting firewall to the setup variables as `extra_ca_pem` and launch the setup again.

To run the setup from a shell instead, install `awx.awx:==24.6.1`, copy `cve/setup_vars.example.yml` to `cve/setup_vars.yml`, set `CONTROLLER_HOST`, `CONTROLLER_USERNAME`, `CONTROLLER_PASSWORD`, `CVE_GITHUB_TOKEN` and `CVE_BOT_PASSWORD`, and run `ansible-playbook playbook-CVE-setupAWX.yml -e @cve/setup_vars.yml`.

## The report

The check ends with one report for all hosts, grouped by what someone has to do:

| Heading | Meaning |
|---|---|
| UPDATE | A fixed package can be installed now |
| REBOOT | The fixed kernel is installed but not running |
| REMOVE OR REPLACE | A vulnerable package that no repository on the host updates any more, usually left by a release upgrade |
| NOT CHECKED | Unreachable, or a release without security data |
| UBUNTU PRO | The fix is only published for Ubuntu Pro |

All headings except UBUNTU PRO make a host show as failed in AWX. Set `fail_on_findings: false` in the variables of `CVE - check hosts` to change that. Set `show_details: true` to list every CVE per host.

### Daily post in Teams

1. In Teams, open the Workflows app and create a workflow from the template *Send webhook alerts to a chat*. For your own chat, edit the workflow's *Post card* action: post as *Flow bot*, in *Chat with Flow bot*, with yourself as recipient. Copy the webhook address and treat it as a password.
2. In AWX, add a credential type `CVE Teams webhook`:

   ```yaml
   # Input configuration
   fields:
     - id: url
       type: string
       label: Webhook address
       secret: true
   required: [url]
   ```

   ```yaml
   # Injector configuration
   env:
     CVE_TEAMS_WEBHOOK: '{{ url }}'
   ```
3. Add a credential of that type with the address, and attach it to `CVE - check hosts`.
4. Add a daily schedule to that template, after the sync has finished. A scheduled check uses the latest definitions and does not wait for approval.

Every run of the template then posts the report. AWX jobs need outbound HTTPS to the host in the webhook address.

### Daily mail

Add this to the variables of `CVE - check hosts`:

```yaml
mail_to: team@example.com, colleague@example.com
mail_from: awx@example.com
mail_host: smtp.example.com
mail_port: 25
```

Then add a daily schedule to that template, after the sync has finished. A scheduled check uses the latest definitions and does not wait for approval.

Mail is encrypted when the server offers STARTTLS. For a server that needs a login, supply `CVE_SMTP_USER` and `CVE_SMTP_PASSWORD` as environment variables through a custom AWX credential type.

The report lists your host names and what is wrong with them. Never publish it in this repository, which is public.

## Security design

- The GitHub token can write to this repository only. The sync writes data to `cve-definitions`, never to `master`, and the check validates that data before using it.
- An approval covers one exact commit. Later pushes cannot change what was approved.
- The sync job signs in to AWX as `cve-sync-bot`, which can start the approval workflow and nothing else. It cannot approve or run checks.
- Host names and results stay in AWX. Nothing about your servers is published.
- AWX runs the code on `master`, so protecting that branch (step 1) matters most.

## Limits

- It checks packages installed with `apt`/`dpkg`. Snaps, containers, pip/npm packages and software installed by hand are not covered.
- Releases without current security data, such as Debian 11, are reported as not checked.
- Sury and PPA packages are recognised by their version and listed as not judged. Packages from other third-party repositories are compared with the distribution's versions, which can be wrong.
- It compares versions. It does not test whether a vulnerability is reachable or mitigated, for example by Livepatch.
- Debian checks cover CVEs that also appear in Canonical's data.
- If the sync publishes definitions but cannot start the workflow, the job fails and does not ask again for those CVEs. Launch `CVE - check hosts` with `all`.

## Tests

`python3 -m unittest discover cve/tests` (needs git, dpkg and ansible-core)

`cve/scripts/vendor/cvss` is an unmodified copy of Red Hat's [cvss](https://pypi.org/project/cvss/) 3.6 library, without its command-line script (LGPLv3+, licence included).
