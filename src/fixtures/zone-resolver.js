'use strict';

// A resolver backed by a plain object, with the same query() shape as the real DoH client.
// Used by the unit tests and by the invented sample domains.
//
// zone keys are "<TYPE> <name>":
//   ["a", "b"]                        records (TXT strings already joined; MX as "10 host.")
//   []                                the name exists but has no records of that type (NODATA)
//   { rcode: 5 }                      a failure code, e.g. REFUSED
//   { rcode: 0, error: 'boom' }       a failure with a message
// A key that is not in the zone is NXDOMAIN.

function makeZoneResolver(zone) {
  const calls = [];
  return {
    calls,
    stats: { queries: 0, cacheHits: 0, fallbacks: 0, failures: 0 },
    async query(name, type) {
      const n = String(name).toLowerCase().replace(/\.$/, '');
      const key = `${type} ${n}`;
      calls.push(key);
      this.stats.queries++;
      const v = zone[key];
      if (v === undefined) return { rcode: 3, answers: [] };
      if (!Array.isArray(v)) {
        return { rcode: v.rcode, answers: (v.answers || []).map((data) => ({ name: n, type, ttl: 300, data })), error: v.error };
      }
      return { rcode: 0, answers: v.map((data) => ({ name: n, type, ttl: 300, data })) };
    },
  };
}

module.exports = { makeZoneResolver };
