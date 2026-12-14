import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import {
  evaluateAction,
  parseDate,
  validateBridge,
  validateEvidenceEvent,
  validateMandateSemantics,
  validateSchema,
} from "../dist/index.js";

// Every conformance manifest case runs against this SDK. The conformance
// fixtures are the single source of expected behavior.
const workspaceFixtures = join(process.cwd(), "..", "conformance", "fixtures");
const snapshotFixtures = join(process.cwd(), "tests", "fixtures", "conformance");
const fixtures = existsSync(join(workspaceFixtures, "manifest.json"))
  ? workspaceFixtures
  : snapshotFixtures;
const loadJson = (path) => JSON.parse(readFileSync(join(fixtures, path), "utf8"));
const manifest = loadJson("manifest.json");
const now = parseDate(manifest.defaults.now);

function actual(testCase) {
  const { category } = testCase;
  if (category === "schema") {
    const errors = validateSchema(testCase.schema, loadJson(testCase.path));
    return [errors.length ? "invalid" : "valid", []];
  }
  if (category === "bridge") {
    const result = validateBridge(loadJson(testCase.path), testCase.bridge_type);
    return [result.valid ? "valid" : "invalid", []];
  }
  const mandate = loadJson(testCase.mandate ?? testCase.path);
  if (validateSchema("mandate", mandate).length) {
    return [category === "action" ? "denied" : "invalid", ["schema_invalid"]];
  }
  if (category === "mandate") {
    const result = validateMandateSemantics(mandate, { now });
    return [result.valid ? "valid" : "invalid", result.reason_codes];
  }
  if (category === "evidence") {
    const result = validateEvidenceEvent(mandate, loadJson(testCase.path), { now });
    return [result.valid ? "valid" : "invalid", result.reason_codes];
  }
  const action = loadJson(testCase.action);
  const context = testCase.context ?? {};
  const request = {
    aump: { version: "0.1.0", type: "action_evaluation_request" },
    mandate_ref: { id: mandate.id, version: "0.1.0" },
    proposed_action: action,
    context,
  };
  assert.deepEqual(validateSchema("action-evaluation", request), []);
  const response = evaluateAction(mandate, action, { now, context });
  assert.deepEqual(validateSchema("action-evaluation", response), []);
  return [response.decision, response.reason_codes];
}

for (const testCase of manifest.cases) {
  test(testCase.id, () => {
    const [decision, reasons] = actual(testCase);
    assert.equal(decision, testCase.expect);
    if (!["schema", "bridge"].includes(testCase.category)) {
      assert.deepEqual([...reasons].sort(), [...(testCase.reason_codes ?? [])].sort());
    }
  });
}
