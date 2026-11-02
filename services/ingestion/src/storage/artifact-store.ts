/** Raw scanner artifact storage: local filesystem or S3-compatible object storage. */
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { Client as MinioClient } from "minio";

export interface ArtifactStore {
  put(key: string, bytes: Uint8Array, contentType?: string): Promise<string>;
}

export class LocalFsArtifactStore implements ArtifactStore {
  constructor(private root: string) {}
  async put(key: string, bytes: Uint8Array): Promise<string> {
    const p = join(resolve(this.root), key);
    await mkdir(dirname(p), { recursive: true });
    await writeFile(p, bytes);
    return `file://${p}`;
  }
}

export class MinioArtifactStore implements ArtifactStore {
  private client: MinioClient;
  private bucket: string;
  private ensured = false;
  constructor() {
    this.bucket = process.env.MINIO_BUCKET ?? "scanner-artifacts";
    this.client = new MinioClient({
      endPoint: process.env.MINIO_ENDPOINT ?? "localhost",
      port: Number(process.env.MINIO_PORT ?? 9000),
      useSSL: (process.env.MINIO_USE_SSL ?? "false") === "true",
      accessKey: process.env.MINIO_ACCESS_KEY ?? "minioadmin",
      secretKey: process.env.MINIO_SECRET_KEY ?? "change-me",
    });
  }
  private async ensureBucket() {
    if (this.ensured) return;
    if (!(await this.client.bucketExists(this.bucket))) await this.client.makeBucket(this.bucket);
    this.ensured = true;
  }
  async put(key: string, bytes: Uint8Array, contentType = "application/octet-stream"): Promise<string> {
    await this.ensureBucket();
    await this.client.putObject(this.bucket, key, Buffer.from(bytes), bytes.byteLength, { "Content-Type": contentType });
    return `s3://${this.bucket}/${key}`;
  }
}

export function makeArtifactStore(): ArtifactStore {
  const backend = process.env.ARTIFACT_BACKEND ?? (process.env.MINIO_ENDPOINT ? "minio" : "local");
  return backend === "minio" ? new MinioArtifactStore() : new LocalFsArtifactStore(process.env.ARTIFACT_DIR ?? "./data/artifacts");
}
