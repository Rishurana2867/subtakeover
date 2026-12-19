---
name: Bug report
about: Create a report to help us improve
title: ''
labels: ''
assignees: ''

---

name: Bug report
description: Something isn't working as expected
labels: ["bug"]
body:
  - type: markdown
    attributes:
      value: |
        Thanks for reporting! **Never paste your API key or real target data here.**
        For security vulnerabilities in the tool itself, see SECURITY.md instead.
  - type: textarea
    id: what-happened
    attributes:
      label: What happened?
      description: What did you expect, and what happened instead?
    validations:
      required: true
  - type: textarea
    id: command
    attributes:
      label: Command you ran
      description: Replace the real domain with example.com and remove your API key.
      render: shell
    validations:
      required: true
  - type: textarea
    id: output
    attributes:
      label: Output / error message
      render: text
  - type: input
    id: python
    attributes:
      label: Python version
      placeholder: "3.11.4"
  - type: input
    id: os
    attributes:
      label: Operating system
      placeholder: "Kali Linux 2025.4"
  - type: dropdown
    id: plan
    attributes:
      label: Shodan plan
      options:
        - Free
        - Membership
        - Freelancer / Small Business
        - Corporate / Enterprise
        - Not sure
