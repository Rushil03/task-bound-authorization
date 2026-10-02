FROM python:3.14.7-slim-bookworm@sha256:9ab8d9c8514b44f90cf0029dd42fdd7e9e211e639c8b995304cc04568dee900f AS test
ENV UV_PROJECT_ENVIRONMENT=/opt/venv UV_CACHE_DIR=/tmp/uv-cache PYTHONDONTWRITEBYTECODE=1
WORKDIR /workspace
RUN python -m pip install --no-cache-dir uv==0.12.15
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-install-project
COPY . .
RUN uv sync --locked && uv build
USER 10001:10001
CMD ["/opt/venv/bin/python", "-m", "pytest", "tests/contracts", "tests/oracle", "tests/unit", "tests/tools", "tests/identity", "tests/gateway", "tests/policy", "tests/experiments", "tests/deployment", "tests/analysis", "tests/raw_artifacts", "-p", "no:cacheprovider"]

FROM test AS runtime-build
USER root
RUN uv sync --locked --no-dev --no-editable

FROM python:3.14.7-slim-bookworm@sha256:9ab8d9c8514b44f90cf0029dd42fdd7e9e211e639c8b995304cc04568dee900f AS runtime
ENV PATH=/opt/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1
COPY --from=runtime-build /opt/venv /opt/venv
WORKDIR /app
USER 10001:10001
ENTRYPOINT ["/opt/venv/bin/python", "-m", "least_privilege_agent.cli"]
