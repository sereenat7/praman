import coreWebVitals from "eslint-config-next/core-web-vitals";
import typescript from "eslint-config-next/typescript";

const config = [
  ...coreWebVitals,
  ...typescript,
  { ignores: [".next/**", "out/**", "coverage/**", "next-env.d.ts", "playwright-report/**", "test-results/**"] },
];

export default config;
