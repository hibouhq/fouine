export function configureExposed(cors: (opts: unknown) => unknown) {
  cors({ origin: true, credentials: true });
  return { dangerouslyAllowSVG: true };
}
