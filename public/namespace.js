// Prefix for runtime names: routes, cookie, headers, token type and browser database.
// Deliberately independent of the package name in package.json, because changing this
// logs users out.
export const NAMESPACE = 'kestrel';
