#!/bin/sh
# Downloads the four jars the Gradle demo uses, so its build needs no other downloads.
set -e
cd "$(dirname "$0")"
mkdir -p libs
get() {
    for i in 1 2 3 4 5 6 7 8 9 10; do
        curl -sf -m 30 -o "libs/$2" "https://repo1.maven.org/maven2/$1" && return 0
        sleep 1
    done
    echo "couldn't download $2" >&2; return 1
}
get junit/junit/4.13.2/junit-4.13.2.jar junit-4.13.2.jar
get org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar hamcrest-core-1.3.jar
get org/jacoco/org.jacoco.agent/0.8.12/org.jacoco.agent-0.8.12-runtime.jar jacocoagent.jar
get org/jacoco/org.jacoco.cli/0.8.12/org.jacoco.cli-0.8.12-nodeps.jar jacococli.jar
