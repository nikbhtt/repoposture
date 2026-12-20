"""repoposture: score the security settings of your own GitHub repositories."""
from .checks import Finding, run_all
from .cli import audit
from .collect import collect, collect_repo
from .score import grade, score, summarize

__all__ = ["Finding", "run_all", "audit", "collect", "collect_repo", "grade", "score", "summarize"]
__version__ = "0.1.0"
