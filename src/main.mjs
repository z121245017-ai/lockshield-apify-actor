import { Actor } from 'apify';
import { runLockShieldActor } from './runner.mjs';

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const hasAnyInput =
    (Array.isArray(input.githubRepos) && input.githubRepos.length > 0) ||
    (Array.isArray(input.lockfileUrls) && input.lockfileUrls.length > 0) ||
    (typeof input.lockfileContent === 'string' && input.lockfileContent.trim().length > 0);

  if (!hasAnyInput) {
    throw new Error(
      'Provide at least one target in "githubRepos", "lockfileUrls", or "lockfileContent".'
    );
  }

  const { summary } = await runLockShieldActor(input, {
    log: Actor.log,
    charge: (opts) => Actor.charge(opts),
    pushData: (item) => Actor.pushData(item),
    setValue: (key, val, opts) => Actor.setValue(key, val, opts),
  });

  Actor.log.info('LockShield audit complete', summary);
} finally {
  await Actor.exit();
}
