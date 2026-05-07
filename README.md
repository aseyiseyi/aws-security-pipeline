\# AWS Security Automation Pipeline



Automated AWS security scanning pipeline built with Python, Lambda, 

Terraform, and GitHub Actions.



\## What it does

\- Audits IAM users for MFA, password age, and excess permissions

\- Scans S3 buckets for public access misconfigurations  

\- Checks security groups for dangerous open ports

\- Sends findings via SNS email alerts every 24 hours



\## Architecture

EventBridge (scheduler) → Lambda functions → SNS → Email alerts



\## Tech Stack

\- Python 3.13

\- AWS Lambda, EventBridge, SNS, IAM, S3

\- Terraform (Infrastructure as Code)

\- GitHub Actions (CI/CD)



\## Security Findings Example

```json

{

&#x20; "total\_findings": 1,

&#x20; "critical": 0,

&#x20; "high": 1,

&#x20; "findings": \[{

&#x20;   "severity": "HIGH",

&#x20;   "check": "AdministratorAccess",

&#x20;   "resource": "paul-admin",

&#x20;   "detail": "User paul-admin has AdministratorAccess"

&#x20; }]

}

```



\## Author

Paul Olayide — AWS Certified DevSecOps Engineer

