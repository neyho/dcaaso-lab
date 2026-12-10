# One image for every component of the lab; the command says which one (lab.main).
FROM clojure:temurin-21-tools-deps

# curl for the health checks of docker-compose.yml and k8s/
RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*
RUN useradd --system --create-home --uid 10001 lab && mkdir /lab /runs && chown lab /lab /runs
USER lab
WORKDIR /lab

# dependencies first, so source changes do not fetch them again
COPY --chown=lab deps.edn .
RUN clojure -P && clojure -Spath > classpath

COPY --chown=lab src src
COPY --chown=lab resources resources
COPY --chown=lab data data

ENV LAB_BIND=0.0.0.0 LAB_RUNS_DIR=/runs JAVA_OPTS="-XX:+UseSerialGC -XX:MaxRAMPercentage=60"
ENTRYPOINT ["sh", "-c", "exec java $JAVA_OPTS -cp \"$(cat classpath)\" clojure.main -m lab.main \"$@\"", "lab"]
CMD ["idp"]
