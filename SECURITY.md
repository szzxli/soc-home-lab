# Security policy

This policy covers the code in [szzxli/soc-home-lab](https://github.com/szzxli/soc-home-lab) and the GitHub Pages site built from it (https://szzxli.github.io/soc-home-lab/).

## How to report a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab, choose **Report a vulnerability**, and fill in the form ([direct link](https://github.com/szzxli/soc-home-lab/security/advisories/new)). Please do not open a public issue or pull request for a security problem.

A useful report says what is affected, how to reproduce it using only your own copy or fork, and what the impact is. Do not include real secrets, API keys, or other people's data.

## What to expect

This is a one-person project. I aim to acknowledge a report within 7 days. After that I will triage it and tell you what I plan to do. I cannot promise a fix date.

## Scope

In scope:

- code and configuration in this repository
- the GitHub Pages site built from this repository

Out of scope:

- third-party services and websites (for example GitHub itself or the analytics service the site loads)
- anyone else's deployment, fork, or account
- findings that need physical access, social engineering, or denial-of-service testing

## Rules for testing

- Test against your own local copy or fork. Do not run tests against third-party systems.
- Do not access, change, or collect other users' data.
- Do not run denial-of-service, spam, or high-volume scanning against the Pages site.

## Rewards

This project does not offer a bug bounty or any payment. If you want to be credited in the fix, say so in your report.
