# vmedia: bun + ffmpeg + libvips. Built and run on cs (see vmedia/server.js):
#   docker build -t vmedia vmedia/
#   docker run -d --name vmedia --network net --restart unless-stopped --cpus 6 --memory 3g \
#     -v ~/vmedia/server.js:/app/server.js:ro -v ~/vmedia/data:/data vmedia
FROM ghcr.io/coinos/bun:1.4.5
RUN apt-get update && apt-get install -y --no-install-recommends ffmpeg libvips-tools ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
CMD ["bun", "server.js"]
