// The one place the package name is written for code. Server, browser client, demo and
// tests all derive paths, cookie, header and storage names from it.
// package.json needs its own copy; a test checks that the two match.
export const PACKAGE_NAME = 'kestrel-session';
