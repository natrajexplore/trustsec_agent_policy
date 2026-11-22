FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY src ./src
RUN pip install --no-cache-dir build && python -m build --wheel --outdir /dist

FROM python:3.12-slim
LABEL org.opencontainers.image.title="trustsec-policy-agent" \
      org.opencontainers.image.description="Effective-access analysis, Zero Trust intents and what-if for Cisco ISE TrustSec" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/natrajexplore/trustsec_agent_policy"
RUN useradd --create-home --uid 10001 tsagent
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm /tmp/*.whl
USER tsagent
WORKDIR /work
ENV PYTHONUNBUFFERED=1
EXPOSE 8000
ENTRYPOINT ["tsagent"]
CMD ["--help"]
