"""AWS Lambda entry point for the LogGuard API.

Lambda does not run a web server. Mangum turns each Lambda event (here,
from a Lambda Function URL) into a normal HTTP request for the same
FastAPI app that the CLI and the Docker image use, so the detection code
is identical everywhere.
"""
from mangum import Mangum

from .api import app

# FastAPI startup and shutdown events are not used, so skip the lifespan step.
handler = Mangum(app, lifespan="off")
