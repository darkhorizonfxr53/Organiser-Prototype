# 🧠 AI Organiser

A small AI-powered productivity assistant that turns messy notes into a summary and structured action items, then keeps those items organised in one place.

## Why I built it

Normal notes are easy to collect and easy to forget. This app focuses on the gap between **writing something down** and **actually knowing what needs to happen next**.

The workflow is:

**Messy notes → AI summary → action items → owner/due date/priority → task board → AI productivity agent**

## Features

### 1. AI note processing
Paste meeting notes, study notes, project notes or a voice-note transcript.

The AI extracts:
- a short summary;
- genuine action items;
- owner, when explicitly stated;
- due date, when explicitly stated;
- priority.

It is instructed **not to invent missing information**.

### 2. Personal accounts
- Register and login.
- SQL database stores user accounts.
- Passwords are stored as salted PBKDF2-SHA256 hashes rather than plain text.
- Each user's notes, projects and tasks are separated by `user_id`.

### 3. Task organisation
- Open / Done status.
- High / Medium / Low priority.
- Due dates.
- Owners.
- Projects.
- Overdue count.
- High-priority count.
- Dashboard metrics.

### 4. AI agent
The organiser has a second AI feature: ask questions about your saved information.

Examples:
- "What should I focus on first?"
- "Which tasks are overdue?"
- "What do I still need to finish?"
- "What did I save from my last project meeting?"

The agent is grounded in the user's saved tasks and notes and is instructed not to invent information.

### 5. Demo mode
If no Gemini API key is configured, the application still runs using a simple fallback analyser. This makes it possible to demonstrate the UI and database without exposing a secret.

## Technology choices

| Technology | Why |
|---|---|
| Python | Familiar, readable and fast to develop |
| Streamlit | Simple way to create a working web application |
| Google Gemini | Natural-language extraction and agent questions |
| SQLite | SQL database without needing a separate database server |
| PBKDF2-SHA256 | Password hashing |
| python-dotenv | Keeps secrets out of source code |

I deliberately chose a small stack because the brief recommends a working application over an unnecessarily ambitious one.

## Run locally

### Windows

```cmd
git clone <YOUR-GITHUB-REPOSITORY-URL>
cd ai-organiser
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

Create `.env` from `.env.example`:

```cmd
copy .env.example .env
```

Put your Gemini API key into `.env`.

Then:

```cmd
streamlit run app.py
```

Open the local address shown by Streamlit, normally:

```text
http://localhost:8501
```

### macOS / Linux

```bash
git clone <YOUR-GITHUB-REPOSITORY-URL>
cd ai-organiser
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

## Deployment

The simplest free deployment route is Streamlit Community Cloud.

1. Push this repository to GitHub.
2. Open Streamlit Community Cloud.
3. Create a new app.
4. Select your GitHub repository.
5. Select `app.py`.
6. Add `GEMINI_API_KEY` under the deployment's secrets/settings.
7. Deploy.

**Do not upload `.env` to GitHub.**

For a production application with multiple users, I would move from local SQLite to PostgreSQL and use a proper authentication/session system.

## Test samples

The `samples/` folder contains three different note sets as required by the brief.

### Sample 1: Group project

Tests:
- multiple people;
- explicit deadlines;
- project priority;
- owner extraction.

### Sample 2: Study planning

Tests:
- personal tasks;
- relative dates;
- priorities;
- tasks without owners.

### Sample 3: Side project

Tests:
- missing owners;
- project work;
- deadlines;
- explicit priority.

## Testing checklist

For each sample:

1. Register a test account.
2. Create/select a project.
3. Paste the sample notes.
4. Analyse them.
5. Check the summary.
6. Check every extracted task.
7. Confirm missing owners/dates are shown as "Not specified".
8. Save the notes.
9. Open Dashboard.
10. Mark at least one task Done.
11. Change a task's priority.
12. Ask the AI agent a question about the saved data.
13. Log out and log in again.
14. Confirm the saved data remains available.

## One place the AI got it wrong

AI extraction is not perfect.

A model may sometimes treat a statement such as:

> "The SQL joins are probably the weakest area."

as an action item even though it is really an observation.

I addressed this in two ways:

1. The extraction prompt explicitly says to include only genuine actions or commitments.
2. The application does not silently invent owners or dates. Missing information is displayed as "Not specified".

This keeps the AI in an assistant role rather than allowing it to make commitments for the user.

## How AI was used to build the application

AI was used throughout development as a coding and design assistant.

It helped with:
- breaking the brief into a minimum viable product;
- choosing the Streamlit + SQLite architecture;
- designing the SQL tables;
- implementing password hashing;
- designing the JSON schema for AI extraction;
- writing prompts;
- identifying edge cases;
- designing the test samples;
- reviewing the README;
- identifying security requirements such as excluding `.env`.

The generated code was then reviewed, tested and adjusted rather than being submitted blindly.

## What I would improve with more time

### 1. Better authentication
Use a production authentication library, secure session cookies and email verification.

### 2. PostgreSQL
SQLite is ideal for this small assignment, but PostgreSQL would be a better hosted multi-user database.

### 3. Calendar integration
Allow users to turn due dates into calendar events.

### 4. Reminders
Email/browser reminders for approaching and overdue tasks.

### 5. Voice input
Allow users to upload or record a voice note and transcribe it before processing.

### 6. Better AI memory
Use embeddings/vector search so the agent can search a much larger archive of previous notes.

### 7. Natural-language task management
Allow commands such as:
- "Mark the WIL report as done."
- "Move the database task to Friday."
- "Make everything for my current project high priority."

### 8. Better analytics
Add completion rates, overdue trends and workload by project.

## Security notes

- `.env` is ignored by Git.
- `organiser.db` is ignored by Git.
- Passwords are never stored as plain text.
- SQL queries use parameterised values rather than string interpolation for user data.
- User-specific records are filtered by `user_id`.
- API keys are loaded from environment variables.

## Project structure

```text
ai-organiser/
├── app.py
├── requirements.txt
├── .env.example
├── .gitignore
├── README.md
└── samples/
    ├── group-project.txt
    ├── study-planning.txt
    └── side-project.txt
```

## Scope

This was intentionally kept small enough to fit the brief's suggested 6–8 hour scope.

The core value is not the number of features. It is the complete workflow:

**capture → understand → organise → act**
