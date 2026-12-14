// Every tunable number on the server side, in one place.

/** Settings you can override through createKestrel(opts). */
export const DEFAULTS = Object.freeze({
  cookieTtlSec: 5 * 60,
  challengeTtlSec: 60,
  bindGraceSec: 60,                   // time allowed to bind after login
  sessionMaxAgeSec: 30 * 24 * 60 * 60,
  rotationGraceSec: 10,               // in-flight requests after a refresh
  expiredTokenRetentionSec: 60 * 60,  // how long sweep() keeps expired cookie tokens
  maxRecentEvents: 50,                // events returned by stats()
  mode: 'enforce',                    // see CHOICES
  keyMismatchAction: 'alert',         // see CHOICES
  rateLimitPerMin: 300,               // requests per address; 0 turns the limit off
});

/** Allowed values for the settings that take a word. See CONFIGURATION.md. */
export const CHOICES = Object.freeze({
  mode: Object.freeze(['enforce', 'monitor']),
  keyMismatchAction: Object.freeze(['revoke', 'alert']),
});

// Fixed on purpose: not options, so they cannot be weakened by configuration.
export const REQUEST_BODY_LIMIT = '16kb';
export const CHALLENGE_BYTES = 24;
export const ID_BYTES = 32;

// Most unanswered challenges the in-memory store keeps.
export const MAX_CHALLENGES = 100_000;
