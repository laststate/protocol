FROM gcr.io/oss-fuzz-base/base-builder-go@sha256:ca966088ca6123e9c28321807fe102f2a55f7bcbf71eb016959ff6dbaec37219
WORKDIR /src
COPY . /src
COPY .clusterfuzzlite/build.sh /build.sh
RUN chmod +x /build.sh
