// Read at call time (not at build time): every route using these is force-dynamic.
export function appVersion(): string {
  return process.env.APP_VERSION ?? 'dev'
}

export function releaseId(): string {
  return process.env.PAAS_RELEASE ?? process.env.RELEASE_ID ?? 'unknown'   // the platform injects PAAS_RELEASE
}
