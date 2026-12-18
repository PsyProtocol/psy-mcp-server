import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

const instructions = `PSY-LANG CONTRACT AUTHORING — QUICKSTART

The language: Psy-lang. A contract is a module of functions; at least one
function must be marked #[contract_method] for the toolchain to discover it.
The compiler (psyup build → dargo) is the authority: write, build, read the
error, fix. Expect 1-3 iterations.

BUILD A CONTRACT (use the psyup_* tools, in order):
  1. psyup_new {name}          — scaffold a project from the official template
  2. write_source {project, path: "src/main.psy", source: <code>}
  3. psyup_build {project}      — compile; fix what it reports; repeat
  4. psyup_deploy {project}     — on-chain (needs the policy to allow
                                  \`deploy_contract\` and a funded wallet)

TYPES (no u64 — this bites everyone):
  Felt   — the field element / integer type, use for amounts and results
  u32    — small integers; literals like 2u32
  Bool   — true / false
  [T; N] — fixed arrays, e.g. [Felt; 4]
  struct — user types with pub fields

CONTRACT SHAPE:
  #[contract_method]
  fn main() -> Felt {
      42
  }

CORE SYNTAX (all from the compiler test suite):
  let x: Felt = 0;            // immutable binding with type
  let mut y: u32 = 1;         // mutable
  sum += (n as Felt);         // arithmetic + explicit \`as\` casts
  for n in 0u32..100u32 { }   // ranges, u32 bounds
  if a < b { } else { }
  assert(a < b, "msg");       // panic with message
  assert_eq(a, b, "msg");     // equality check
  return a + b;               // explicit return

ERRORS YOU WILL SEE (and their fixes):
  "Unresolved type u64"        → use Felt or u32
  "add #[contract_method]"     → mark at least one fn with #[contract_method]
  "Unable to discover contract methods" → same fix as above
`;

const topics = [
  { aliases: ["types", "type", "felt", "u32", "bool"], text: `TYPES — Psy-lang has Felt, u32, Bool, arrays [T; N], structs, enums.
There is NO u64 (compiler rejects it: 'Unresolved type u64').
Use Felt for amounts/results, u32 for small counters, Bool for flags.
Literals: 42 (Felt), 2u32 (u32), true/false (Bool).` },
  { aliases: ["contract", "contract_method", "method"], text: `#[contract_method] — marks a function as a callable contract method.
The toolchain discovers methods via this attribute; without it the
build fails: 'Unable to discover contract methods: add #[contract_method]
to at least one function'. Put it directly above fn.
Example:
  #[contract_method]
  fn main() -> Felt {
      42
  }` },
  { aliases: ["variables", "let", "letmut"], text: `VARIABLES —
  let x: Felt = 0;          // immutable, type annotated
  let mut y: u32 = 1;       // mutable (required to reassign)
Reassigning an immutable binding is a compile error.` },
  { aliases: ["control", "if", "for", "loop"], text: `CONTROL FLOW —
  for n in 0u32..100u32 { sum += (n as Felt); }   // range loop
  if a < b { } else { }                            // branches
  return x;                                        // explicit return` },
  { aliases: ["assert", "assertion", "assert_eq"], text: `ASSERTS —
  assert(a < b, "a != b");      // panic with message if false
  assert_eq(b - a, 1, "msg");   // equality with message
Useful for input validation at the top of methods.` },
  { aliases: ["struct", "structs", "array", "arrays"], text: `STRUCTS + ARRAYS —
  struct Person {
      pub age: Felt,
      pub hw: [HW; 2],
  }
  let mut arr: [Person; 2] = [person1, person2];
  arr[0].age = 5;              // field access + mutation
Constructor: \`new TestItem { id: 1, value: 10 }\`.` },
  { aliases: ["operators", "arith", "math"], text: `OPERATORS — + - * / % (modulo) ** (power), comparisons < <= > >= == !=,
logical and/or. Type conversions are EXPLICIT: (n as Felt).
No implicit numeric coercion — cast with \`as\`.` },
  { aliases: ["storage", "state"], text: `CONTRACT STATE — the stdlib provides Storage/StorageNew traits
(psy-std/storage.psy): \`pub fn new(offset: Felt, metadata) -> Self\`,
\`pub fn read(...)\`, \`pub fn write(...)\`. Use these to persist state
across calls; plain locals are per-call.` },
 ];

export function registerPsyLang(server: McpServer) {
  const annotations = { readOnlyHint: true };
  server.registerTool("psy_agent_instructions", { description: "Psy-lang contract authoring quickstart.", annotations }, () => ({
    content: [{ type: "text", text: JSON.stringify({ status: "ok", instructions }) }],
  }));
  server.registerTool("psy_get_doc", { description: "Look up Psy-lang syntax by topic.", annotations,
    inputSchema: { topic: z.string() } }, ({ topic }) => {
    const entry = topics.find(t => t.aliases.includes(topic.trim().toLowerCase()));
    const known = topics.map(t => t.aliases[0]).join(", ");
    const body = entry ? { status: "ok", topic, doc: entry.text } :
      { status: "error", error: "Unknown topic: " + topic, topics: known };
    return { isError: !entry, content: [{ type: "text", text: JSON.stringify(body) }] };
  });
}
