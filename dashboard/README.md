# amaterasu hunt dashboard

Local-only, no-auth dashboard for visualizing hunt-run telemetry: status per
target, decisions, tech, candidates, and confirmed findings. Reads
`targets/<apex>/state.json` and `targets/<apex>/events.jsonl` directly — no
database.

## Run the backend

From the parent directory of this repo (the `amaterasu` package's import root):

    pip3 install -r amaterasu/dashboard/backend/requirements.txt
    cd amaterasu/dashboard/backend
    uvicorn main:app --reload --port 8000

## Run the frontend

    cd amaterasu/dashboard/frontend
    npm install
    npm run dev

Open http://localhost:5173. The backend must be running on port 8000 (see
`src/api.js` for the hardcoded base URL).

## Run the tests

    # backend (from the parent dir of the amaterasu repo)
    python3 -m pytest amaterasu/dashboard/backend/tests -v

    # frontend
    cd amaterasu/dashboard/frontend && npm test
