#!/usr/bin/env bash
set -e

cd "$(dirname "$0")"

# Load .env if it exists
if [ -f .env ]; then
    export $(grep -v '^#' .env | xargs)
fi

# Check API key
if [ -z "$ANTHROPIC_API_KEY" ]; then
    echo "ERROR: ANTHROPIC_API_KEY not set."
    echo "Create a .env file in this directory with:"
    echo "  ANTHROPIC_API_KEY=sk-ant-your-key-here"
    exit 1
fi

# Kill anything already on port 8888
lsof -ti:8888 | xargs kill -9 2>/dev/null || true
sleep 1

echo "Starting RedTeam Agents on http://localhost:8888"
echo "Press Ctrl+C to stop."
echo ""

python3 main.py
