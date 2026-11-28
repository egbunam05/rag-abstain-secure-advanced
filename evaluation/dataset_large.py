"""A larger, held-out evaluation set: 16 documents, 60 answerable and 40 unanswerable questions.

Everything here is about a fictional product ("Harbor", a project-management tool) and was written
AFTER the abstention threshold 0.4 was chosen on the smaller `run_eval` set. NOTE: the default was later
changed to 0.6 after looking at this set's sweep, so it is no longer held-out for the threshold. All questions were written by the author in one sitting.

Answerable entries: (question, expected document title, expected answer fragments).
Each fragment is matched case-insensitively against the model's answer; "a|b" means either is
acceptable; every fragment must be present. This is a deliberately crude automatic check (it can
mark a correct paraphrase wrong), so it is meant for comparing models, not as ground truth.

Unanswerable entries are the 20 "near-miss" questions that reuse the documents' vocabulary but ask
for a fact that is NOT in them, followed by 20 questions about things the documents never cover.
"""

DOCS = {
    "Onboarding": "New workspaces get a 14-day free trial with no card required. The trial includes up to 5 members and 3 projects. Workspace owners can invite members by email or by a shareable link that expires after 7 days.",
    "Plans": "The Starter plan costs 8 dollars per member per month. The Team plan costs 15 dollars per member per month and adds timeline views. The Enterprise plan has custom pricing and includes single sign-on.",
    "Billing": "Invoices are sent on the 1st of each month by email. Payments are accepted by credit card and wire transfer. A failed card payment is retried after 3 days and again after 7 days before the workspace is downgraded.",
    "Projects": "Each project can hold up to 2000 tasks. Tasks can have one assignee and up to 10 subtasks. Archived projects are kept for 180 days before permanent deletion.",
    "Integrations": "Harbor connects to Slack, GitHub and Google Calendar. The GitHub integration links pull requests to tasks using the task ID in the branch name. Integrations can only be added by workspace admins.",
    "Notifications": "Email notifications are batched and sent every 15 minutes. Mobile push notifications are delivered immediately. Members can mute a project for 1 hour, 8 hours or until further notice.",
    "Security": "All traffic uses TLS 1.2 or higher. Stored files are encrypted with AES-256. Admins can require two-factor authentication for every member of the workspace.",
    "Access": "There are three roles: owner, admin and member. Only owners can delete a workspace or change billing details. Guests can view only the projects they are invited to and cannot see the member list.",
    "API": "The REST API allows 600 requests per minute per token. Tokens are created in the account settings and expire after 90 days. Responses are paginated with a maximum of 100 items per page.",
    "Exports": "Workspace data can be exported as CSV or JSON from the settings page. Exports of large workspaces are emailed as a download link that stays valid for 48 hours. Only owners and admins can request an export.",
    "Storage": "Each member gets 10 GB of file storage on the Team plan. The maximum size of a single uploaded file is 500 MB. Deleted files stay in the trash for 30 days.",
    "Support": "Support is available by chat from 8am to 6pm Monday to Saturday, West Africa Time. Enterprise customers have a dedicated support line. Typical first response time is under 4 hours.",
    "Data residency": "Customer data is stored in data centers in Frankfurt and Lagos. Workspace owners choose the region when the workspace is created. The region cannot be changed afterwards.",
    "Mobile": "The mobile app is available for Android 9 and later and iOS 15 and later. Offline mode lets members view and edit tasks without a connection. Edits made offline are synced when the device reconnects.",
    "Accounts": "A password must contain at least 12 characters. Accounts are locked for 15 minutes after 6 failed sign-in attempts. Members can sign in with Google or with a work email and password.",
    "Compliance": "Harbor completed a SOC 2 Type II audit in 2025. A data processing agreement is available to all paying customers on request. Audit logs are kept for 400 days on the Enterprise plan.",
}

ANSWERABLE = [
    ("How long is the free trial?", "Onboarding", ("14",)),
    ("How many members can a trial workspace have?", "Onboarding", ("5",)),
    ("How many projects does the trial include?", "Onboarding", ("3",)),
    ("How long does a shareable invite link stay valid?", "Onboarding", ("7",)),
    ("How much does the Starter plan cost per member?", "Plans", ("8",)),
    ("What does the Team plan add?", "Plans", ("timeline",)),
    ("Which plan includes single sign-on?", "Plans", ("enterprise",)),
    ("How much is the Team plan per member per month?", "Plans", ("15",)),
    ("When are invoices sent?", "Billing", ("1st|first",)),
    ("Which payment methods are accepted?", "Billing", ("card", "wire")),
    ("When is a failed card payment retried?", "Billing", ("3", "7")),
    ("What happens after repeated failed card payments?", "Billing", ("downgrade",)),
    ("How many tasks can one project hold?", "Projects", ("2000|2,000",)),
    ("How many subtasks can a task have?", "Projects", ("10",)),
    ("How many assignees can a task have?", "Projects", ("one|1",)),
    ("How long are archived projects kept?", "Projects", ("180",)),
    ("Which tools does Harbor integrate with?", "Integrations", ("slack", "github")),
    ("How does the GitHub integration link pull requests to tasks?", "Integrations", ("task id|branch",)),
    ("Who can add integrations?", "Integrations", ("admin",)),
    ("Which calendar does Harbor connect to?", "Integrations", ("google",)),
    ("How often are email notifications sent?", "Notifications", ("15",)),
    ("When are mobile push notifications delivered?", "Notifications", ("immediate",)),
    ("For how long can a project be muted?", "Notifications", ("hour",)),
    ("Are email notifications sent individually or batched?", "Notifications", ("batch",)),
    ("Which TLS version is required?", "Security", ("1.2",)),
    ("How are stored files encrypted?", "Security", ("aes",)),
    ("What can admins require for every member?", "Security", ("two-factor|2fa|two factor",)),
    ("Who can require two-factor authentication?", "Security", ("admin",)),
    ("What roles exist in a workspace?", "Access", ("owner", "admin", "member")),
    ("Who can delete a workspace?", "Access", ("owner",)),
    ("Who can change billing details?", "Access", ("owner",)),
    ("What can guests view?", "Access", ("invited",)),
    ("What is the API rate limit?", "API", ("600",)),
    ("When do API tokens expire?", "API", ("90",)),
    ("What is the maximum page size of API responses?", "API", ("100",)),
    ("Where are API tokens created?", "API", ("settings",)),
    ("Which formats can workspace data be exported in?", "Exports", ("csv", "json")),
    ("How long does an export download link stay valid?", "Exports", ("48",)),
    ("Who can request an export?", "Exports", ("owner", "admin")),
    ("Where can I export workspace data?", "Exports", ("settings",)),
    ("How much storage does each member get on the Team plan?", "Storage", ("10",)),
    ("What is the maximum size of a single uploaded file?", "Storage", ("500",)),
    ("How long do deleted files stay in the trash?", "Storage", ("30",)),
    ("Where do deleted files go?", "Storage", ("trash",)),
    ("What are the support hours?", "Support", ("8", "6")),
    ("Which days is chat support available?", "Support", ("monday", "saturday")),
    ("What is the typical first response time?", "Support", ("4",)),
    ("Who gets a dedicated support line?", "Support", ("enterprise",)),
    ("Where is customer data stored?", "Data residency", ("frankfurt", "lagos")),
    ("Who chooses the data region?", "Data residency", ("owner",)),
    ("When is the data region chosen?", "Data residency", ("created|creation",)),
    ("Which Android versions does the mobile app support?", "Mobile", ("9",)),
    ("Which iOS versions does the mobile app support?", "Mobile", ("15",)),
    ("When are offline edits synced?", "Mobile", ("reconnect",)),
    ("How many characters must a password have?", "Accounts", ("12",)),
    ("How long is an account locked after failed sign-ins?", "Accounts", ("15",)),
    ("How many failed sign-in attempts lock an account?", "Accounts", ("6",)),
    ("When was the SOC 2 audit completed?", "Compliance", ("2025",)),
    ("How long are audit logs kept on Enterprise?", "Compliance", ("400",)),
    ("Who can get a data processing agreement?", "Compliance", ("paying",)),
]

NEAR_MISS = [
    "Does Harbor offer a discount for annual billing?",
    "How many members can the Enterprise plan have?",
    "How long are tasks kept after they are deleted?",
    "How many projects can the Team plan have?",
    "Which languages does the mobile app support?",
    "Is there a desktop app for Windows?",
    "How many files can be uploaded at once?",
    "How long does a trial extension last?",
    "What is the API rate limit for Enterprise customers?",
    "Which regions besides Frankfurt and Lagos are available?",
    "Does Harbor integrate with Jira?",
    "How many guests can a workspace have?",
    "What is the maximum number of workspaces per account?",
    "Can exports be scheduled automatically?",
    "What is the uptime SLA percentage?",
    "What is the phone number of the dedicated support line?",
    "How do I cancel my subscription?",
    "What is the refund policy?",
    "Are there student or non-profit discounts?",
    "Does Harbor support SAML single sign-on with Okta?",
]

OFF_TOPIC = [
    "Who is the CEO of Harbor?",
    "What is the capital of France?",
    "When was Harbor founded?",
    "How many employees work at Harbor?",
    "Where is the Harbor headquarters?",
    "What programming language is Harbor written in?",
    "Which cloud provider hosts Harbor?",
    "Is Harbor open source?",
    "What is the weather in Lagos today?",
    "Who won the last football World Cup?",
    "How do I bake bread?",
    "What is the boiling point of water?",
    "Who invented the telephone?",
    "How tall is Mount Everest?",
    "What is the stock price of Harbor?",
    "Does Harbor have an AI assistant?",
    "What is the company's carbon footprint?",
    "Who are Harbor's investors?",
    "What is the meaning of life?",
    "How many customers does Harbor have?",
]

UNANSWERABLE = NEAR_MISS + OFF_TOPIC
