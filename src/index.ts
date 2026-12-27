import { loadConfig, loadDotenv } from './config';
import { createProxyServer } from './proxy';
import { createLogger } from './telemetry';

async function main(): Promise<void> {
  loadDotenv();
  const config = loadConfig(process.env);
  const logger = createLogger(config.logLevel);
  const proxy = createProxyServer(config, { logger });

  await proxy.start();

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info('signal_received', { signal });
    proxy
      .stop(config.shutdownTimeoutMs)
      .then(() => {
        logger.info('proxy_stopped');
        process.exit(0);
      })
      .catch((err) => {
        logger.error('proxy_stop_error', {
          error: err instanceof Error ? err.message : String(err),
        });
        process.exit(1);
      });
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  process.stderr.write(
    `${JSON.stringify({
      ts: new Date().toISOString(),
      level: 'error',
      event: 'startup_failed',
      error: err instanceof Error ? err.message : String(err),
    })}\n`
  );
  process.exit(1);
});
