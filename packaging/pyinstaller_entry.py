"""PyInstaller entry point for the standalone signalpilot/kubectl-signalpilot binary."""
from signalpilot.cli import app

if __name__ == "__main__":
    app()
