# CLAUDE.md — Gödel Task Router

## Project Overview

Gödel Task Router is a **GitHub Action** (v3.5.0) providing quantum-classical code analysis via a 52-agent swarm with flash sync coordination. It runs as a Node.js 20 action and is published as a proprietary product with tiered pricing (Community/Pro/Enterprise).

- **Language:** JavaScript (Node.js, no TypeScript)
- **Runtime:** GitHub Actions (`node20`)
- **License:** Proprietary (Patent Pending) — see `LICENSE`
- **AWS Partner Solution ID:** S-0084812

## Repository Structure

```
godel-code-review/
├── action.yml                  # GitHub Action definition (inputs/outputs)
├── package.json                # v3.5.0, npm scripts, dependencies
├── LICENSE                     # Proprietary license
├── README.md                   # User-facing documentation
├── dist/                       # Compiled output (ncc bundle)
├── src/
│   ├── index.js                # Main entry point (~60KB, GitHub Action runner)
│   ├── quantum-classical-sdk.js  # Core SDK — GodelTaskRouter orchestrator
│   ├── epoch1-ast-analyzer.js    # Classical AST analysis engine
│   ├── qcm-integration-hub.js   # Quantum-Classical Mesh bridge
│   ├── swarm-flash-sync.js       # 26-node swarm matrix + consensus protocols
│   ├── flash-sync-all-nodes.js   # Full-node sync orchestrator
│   ├── autonomous-agent-controller.js  # Zero-trust autonomous agent system
│   ├── slack-autonomous-integration.js # Slack automation layer
│   ├── integrations/
│   │   ├── index.js              # IntegrationHub facade
│   │   ├── integration-config.js # Tier-based feature gating (IntegrationManager)
│   │   ├── aws-bedrock-integration.js  # AWS Bedrock Claude integration
│   │   ├── sarif-exporter.js     # SARIF format export for GitHub Code Scanning
│   │   ├── slack-integration.js  # Slack webhook/event integration
│   │   └── webhook-server.js     # Multi-platform webhook server
│   └── __tests__/
│       ├── epoch1-ast-analyzer.test.js  # AST analyzer tests
│       └── swarm-agents.test.js         # Swarm agent tests
├── .github/workflows/
│   ├── godel-review.yml                   # Basic PR review workflow
│   ├── epochcore-master-flash-sync.yml    # Master flash sync workflow
│   └── quantum-flash-sync-cascade.yml     # Quantum cascade workflow
├── pack.json / pack.csv / pack.txt        # Marketplace metadata
└── node_modules/                          # Installed dependencies
```

## Build & Development Commands

```bash
npm run build     # Bundle with @vercel/ncc → dist/index.js
npm test          # Run Jest tests (--passWithNoTests)
npm run lint      # ESLint on src/
npm run prepare   # Alias for build (runs on npm install)
```

## Dependencies

**Runtime:**
- `@actions/core` ^1.10.0 — GitHub Actions toolkit
- `@actions/github` ^6.0.0 — GitHub API client

**Optional:**
- `@aws-sdk/client-bedrock-runtime` ^3.450.0 — AWS Bedrock (Enterprise tier)

**Dev:**
- `@vercel/ncc` ^0.38.0 — Single-file bundler for GitHub Actions
- `jest` ^29.7.0 — Test framework

## Architecture

### Analysis Pipeline (4 phases)

```
Input Files
  → Phase 1: Classical AST Analysis (EPOCH1ASTAnalyzer)
  → Phase 2: Quantum-Classical Mesh (QuantumClassicalMesh)
  → Phase 3: Swarm Consensus (SwarmController, 26 nodes A-Z)
  → Phase 4: Flash Sync (FlashSyncEngine @ 7777.77Hz)
  → Unified Results (GodelTaskRouter weighted scoring)
```

### Key Classes

| Class | File | Purpose |
|-------|------|---------|
| `GodelTaskRouter` | `quantum-classical-sdk.js` | Main orchestrator — composes all phases |
| `EPOCH1ASTAnalyzer` | `epoch1-ast-analyzer.js` | AST-based code quality, complexity, security analysis |
| `QuantumClassicalMesh` | `qcm-integration-hub.js` | Quantum-classical bridge layer |
| `SwarmMatrix` | `swarm-flash-sync.js` | 26-node (A-Z) distributed swarm network |
| `ConsensusProtocol` | `swarm-flash-sync.js` | Multi-algorithm voting (Phi-weighted, Byzantine, Harmonic, Quantum) |
| `AutonomousAgent` | `autonomous-agent-controller.js` | Zero-trust verified agent |
| `IntegrationHub` | `integrations/index.js` | Facade for all external integrations |
| `IntegrationManager` | `integrations/integration-config.js` | Tier-based access control |

### Module Exports (package.json `exports`)

```
.           → dist/index.js        (compiled action)
./sdk       → src/quantum-classical-sdk.js
./ast       → src/epoch1-ast-analyzer.js
./qcm       → src/qcm-integration-hub.js
./swarm     → src/swarm-flash-sync.js
./autonomous → src/autonomous-agent-controller.js
./slack     → src/slack-autonomous-integration.js
./orchestrator → src/flash-sync-all-nodes.js
./integrations → src/integrations/index.js
```

## Code Conventions

### Naming

- **Files:** kebab-case (`quantum-classical-sdk.js`, `flash-sync-all-nodes.js`)
- **Classes:** PascalCase with acronyms (`EPOCH1ASTAnalyzer`, `GodelTaskRouter`, `QSCLogStream`)
- **Constants:** UPPER_SNAKE_CASE (`PHI`, `RESONANCE_FREQ`, `QUANTUM_SEAL`, `CASCADE_LEVELS`)
- **Variables/methods:** camelCase (`analyzeCode`, `flashSyncAllNodes`, `coherenceThreshold`)
- **Private methods:** underscore prefix (`_verifyAction()`, `_performAction()`, `_calculateCoherence()`)
- **Events:** lowercase with colons (`github:event`, `pulse:start`)
- **Test files:** `filename.test.js` inside `src/__tests__/`

### Patterns

- **Composition over inheritance** — `GodelTaskRouter` composes `EPOCH1ASTAnalyzer`, `QuantumClassicalMesh`, `SwarmController`
- **Factory functions** — `createGodelRouter()`, `createSwarmController()`, `createIntegrationManager()`
- **Constructor with defaults** — `constructor(options = {})` with spread: `{ ...defaults, ...options }`
- **Status objects over exceptions** — Return `{ success: false, reason: '...' }` instead of throwing
- **Graceful degradation** — try-catch blocks that set error state rather than propagating
- **JSDoc for documentation** — No TypeScript; uses `@param` and `@returns` JSDoc comments

### Domain Constants (shared across modules)

```javascript
PHI = 1.618033988749895       // Golden ratio
RESONANCE_FREQ = 7777.77     // Flash sync frequency (Hz)
QUANTUM_SEAL = '40668c787c463ca5'  // Gödel seal
CASCADE_LEVELS = ['micro', 'meso', 'macro', 'meta']
```

### Tier System

Features are gated by license tier:
- **Community (Free):** 8 agents, auto-fix, basic review
- **Pro ($29/mo):** 26 agents, optimization, watermarking, SARIF, Slack
- **Enterprise ($199/mo):** 52 agents, AWS Bedrock, Security Hub, custom endpoints

## Testing

- **Framework:** Jest 29
- **Run:** `npm test`
- **Test location:** `src/__tests__/`
- **Convention:** `describe()` blocks grouped by class/feature, `test()` for individual cases
- **Pattern:** `beforeEach` for instance creation, async handlers with `await`
- **Current coverage:** 2 test files (AST analyzer + swarm agents)

## Commit Message Convention

```
type(scope): description
```

Examples from history:
- `feat(v3.5): Add test suites for AST analyzer and swarm agents`
- `feat(v3.4): Flash sync all nodes + autonomous agent controller`
- `ci: Add quantum flash sync cascade workflow`
- `chore: Update action.yml description`

Types: `feat`, `fix`, `ci`, `chore`
Scope is typically the version tag (e.g., `v3.5`) or feature area (e.g., `ast`, `ci`).

## Important Notes for AI Assistants

1. **Build after changes:** Always run `npm run build` after modifying source files — the action executes from `dist/index.js`, not source directly.
2. **No TypeScript:** This is a pure JavaScript project. Do not introduce TypeScript files.
3. **Proprietary code:** This is patent-pending proprietary software. Do not suggest open-sourcing or relicensing.
4. **Quantum watermarks:** Many files contain watermark comments (`QUANTUM_WATERMARK: GÖDEL_SEAL=...`). Do not remove these.
5. **`index.js` is large:** The main entry point (`src/index.js`) is ~60KB. It contains the 52-agent swarm definitions, GitHub Action runner logic, and auto-fix implementation. Prefer editing specific modules over this file when possible.
6. **Tiered features:** When adding features, respect the tier system. Gate new capabilities appropriately via `IntegrationManager`.
7. **No git hooks:** There is no Husky or lint-staged configuration. Lint manually with `npm run lint`.
8. **Optional dependencies:** `@aws-sdk/client-bedrock-runtime` is optional. Code that uses it must handle its absence gracefully.
