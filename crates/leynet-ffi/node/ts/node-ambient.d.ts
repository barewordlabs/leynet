/* Minimal ambient declarations for zero-dependency Node.js compilation without @types/node. */

interface ImportMeta {
  readonly url: string;
}

declare module "node:module" {
  export function createRequire(filename: string): (id: string) => unknown;
}

declare module "node:fs" {
  export function existsSync(path: string): boolean;
}

declare module "node:path" {
  export function dirname(path: string): string;
  export function resolve(...paths: string[]): string;
}

declare module "node:url" {
  export function fileURLToPath(url: string): string;
}

declare namespace NodeJS {
  interface ProcessEnv {
    [key: string]: string | undefined;
  }
  interface Process {
    readonly env: ProcessEnv;
    readonly platform: string;
    readonly arch: string;
  }
}

declare var process: NodeJS.Process;
