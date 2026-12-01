// ESLint flat config: TypeScript-aware rules from typescript-eslint, with
// formatting left to Prettier (eslint-config-prettier turns off style rules).
import js from "@eslint/js";
import prettier from "eslint-config-prettier";
import tseslint from "typescript-eslint";

export default tseslint.config(
  // simnet/ runs inside a HardKAS checkout (.github/workflows/simnet.yml) and is type-checked there.
  { ignores: ["node_modules/", "coverage/", "dist/", "vendor/", ".stimuli-testnet/", "simnet/"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
    },
  },
  prettier,
);
