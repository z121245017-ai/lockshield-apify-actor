import { Actor, log } from 'apify';
import { runLockShieldActor } from './runner.mjs';

await Actor.main(async () => {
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

  const charging = Actor.getChargingManager();
  const usesPpe = charging.getPricingInfo().isPayPerEvent;
  const { summary } = await runLockShieldActor(input, {
    log,
    canCharge: (eventName) => !usesPpe || charging.calculateMaxEventChargeCountWithinLimit(eventName) >= 1,
    charge: ({ eventName, count }) => usesPpe
      ? Actor.charge({ eventName, count })
      : { chargedCount: count },
    pushData: (item) => Actor.pushData(item),
    setValue: (key, val, opts) => Actor.setValue(key, val, opts),
  });

  log.info('LockShield audit complete', summary);
});
