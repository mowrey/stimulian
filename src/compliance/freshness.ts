// Freshness of the bundled OFAC SDN address list, for the scheduled CI check
// (.github/workflows/sdn-freshness.yml, scripts/check-sdn-freshness.ts).
// cosign-check refuses once the list is more than MAX_LIST_AGE_DAYS old; this
// check fails a week before that so there is time to refresh it. Not legal advice.
import { listAgeDays, MAX_LIST_AGE_DAYS } from "./screening.ts";
import type { SdnAddressList } from "./sdn.ts";

/** Fail the scheduled check when co-signing would be refused within this many days. */
export const EXPIRY_WARNING_DAYS = 7;
/** Fewer addresses than this suggests OFAC changed the format or the update went wrong (1,078 on 2026-11-20). */
export const MIN_ADDRESS_COUNT = 500;

export interface SdnFreshness {
  ok: boolean;
  publishDate: string;
  ageDays: number;
  /** First day (UTC) on which cosign-check refuses to co-sign with this list. */
  refusedFrom: string;
  daysUntilRefused: number;
  addressCount: number;
  sdnEntryCount: number;
  problems: string[];
}

export function sdnFreshness(
  list: Pick<SdnAddressList, "publishDate" | "addressCount" | "sdnEntryCount" | "addresses">,
  nowMs = Date.now(),
  opts: { warnDays?: number; minAddresses?: number } = {},
): SdnFreshness {
  const warnDays = opts.warnDays ?? EXPIRY_WARNING_DAYS;
  const minAddresses = opts.minAddresses ?? MIN_ADDRESS_COUNT;
  const ageDays = listAgeDays(list.publishDate, nowMs);
  // cosign-check refuses when ageDays > MAX_LIST_AGE_DAYS.
  const daysUntilRefused = MAX_LIST_AGE_DAYS + 1 - ageDays;
  const refusedFrom = new Date(Date.parse(`${list.publishDate}T00:00:00Z`) + (MAX_LIST_AGE_DAYS + 1) * 86_400_000)
    .toISOString()
    .slice(0, 10);
  const problems: string[] = [];
  if (daysUntilRefused <= 0) {
    problems.push(`the list is ${ageDays} days old: cosign-check has refused to co-sign since ${refusedFrom}`);
  } else if (daysUntilRefused <= warnDays) {
    problems.push(`the list is ${ageDays} days old: cosign-check will refuse to co-sign from ${refusedFrom} (in ${daysUntilRefused} days)`);
  }
  if (list.addressCount !== list.addresses.length) {
    problems.push(`addressCount says ${list.addressCount} but the list holds ${list.addresses.length} addresses`);
  }
  if (list.addresses.length < minAddresses) {
    problems.push(
      `only ${list.addresses.length} addresses (expected at least ${minAddresses}): check the OFAC format and rerun the update`,
    );
  }
  return {
    ok: problems.length === 0,
    publishDate: list.publishDate,
    ageDays,
    refusedFrom,
    daysUntilRefused,
    addressCount: list.addresses.length,
    sdnEntryCount: list.sdnEntryCount,
    problems,
  };
}
