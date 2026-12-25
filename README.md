# Cockpit - Stored XSS via File upload to RCE

This repository contains my notes on a vulnerability chain I found while testing Cockpit.

The issue starts with weaknesses in the asset upload checks. By combining those weaknesses with the way uploaded files are served, it was possible to trigger stored XSS. The research also looked at the archive extraction feature, where files inside an archive did not appear to go through the same checks as normal uploads.

Taken together, these issues could lead to remote code execution under the conditions described in the report.


Affected version: [v2.14.1](https://github.com/Cockpit-HQ/Cockpit)

### Disclosure & Acknowledgment

An email reporting this vulnerability was sent to the Cockpit developers on October 30, 2026, following the project's [Security Policy](https://github.com/Cockpit-HQ/Cockpit/security).

The issue was subsequently remediated by the developer. However, I was not credited or acknowledged as the vulnerability finder.

Proof:

![Evidence2](evidence/image18.png)


## What I found

The research covers four related issues:

1. **Incomplete extension denylist (CWE-184)** - some extensions were not covered by the upload filter.
2. **File type validation bypass (CWE-434)** - the file content could be interpreted differently from what the upload checks expected.
3. **Stored XSS (CWE-79)** - uploaded content was served in a way that allowed JavaScript to run in the application's origin.
4. **Insufficient archive validation (CWE-20)** - files extracted from an uploaded archive were not checked in the same way as direct uploads.

The main finding is the chain formed by these issues, rather than any one check in isolation.



## Impact

The report describes a scenario where an account with asset-upload permission uploads the crafted file, and a privileged user later opens it. The XSS then runs in that user's browser context. The archive extraction weakness can be reached through the privileged workflow, leading to the reported RCE impact.

The exact impact depends on the application's configuration, the permissions involved, and the privileges of the process handling extraction.


## Repository layout

- `docs/walkthrough.md` - walkthrough with screenshot placeholders.
- `evidence/` - place for screenshots that have been cleaned up for public release.

## Severity

My notes initially treated the stored XSS as **Medium** until the privileged-user scenario was confirmed. The final assessment rates the full chain **Critical (CVSS 3.1: 9.0)**, assuming the prerequisites described in the report are met.

That score applies to the complete chain in the tested scenario. It should not be taken as the severity of each issue on its own or assumed to apply to every Cockpit installation.

## Notes

This write-up is based on my testing notes dated 28 October 2026. It is not an independent verification of the issue against current Cockpit versions.

I have left out working exploit code. Any testing should be limited to systems you own or have permission to assess.


