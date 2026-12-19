export function configureProtected(cors: (opts: unknown) => unknown) {
  cors({ origin: "https://app.example.invalid", credentials: true });
  return { dangerouslyAllowSVG: false };
}
