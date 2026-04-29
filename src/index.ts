#!/usr/bin/env node
/**
 * mcp-password-generator — MCP server for Password Generator Pro.
 *
 * Generates cryptographically secure passwords and passphrases using
 * Node.js crypto.randomBytes. All randomness comes from the OS CSPRNG —
 * Math.random() is never used.
 *
 * Usage:
 *   npx mcp-password-generator
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  Tool,
} from '@modelcontextprotocol/sdk/types.js';
import crypto from 'crypto';

// ─── Word list (200 words for passphrase mode) ────────────────────────────────

const WORD_LIST: string[] = [
  'apple', 'bridge', 'candle', 'dance', 'eagle', 'forest', 'garden', 'hammer',
  'island', 'jungle', 'kettle', 'lemon', 'marble', 'needle', 'ocean', 'pencil',
  'quartz', 'rabbit', 'silver', 'tiger', 'umbrella', 'violet', 'walnut', 'xenon',
  'yellow', 'zebra', 'anchor', 'barrel', 'castle', 'dragon', 'ember', 'falcon',
  'glacier', 'harbor', 'igloo', 'jasper', 'kitten', 'lantern', 'mirror', 'nectar',
  'onion', 'pebble', 'quiver', 'raven', 'saddle', 'thorn', 'ulcer', 'viper',
  'willow', 'xylem', 'yonder', 'zenith', 'amber', 'bison', 'cobalt', 'delta',
  'epoch', 'flame', 'gravel', 'honey', 'ivory', 'jade', 'kelp', 'lotus',
  'maple', 'nomad', 'orbit', 'prism', 'ridge', 'storm', 'turbo', 'unity',
  'vapor', 'wheat', 'xerox', 'yacht', 'zephyr', 'atlas', 'blaze', 'cipher',
  'dune', 'exile', 'flint', 'grove', 'haven', 'inlet', 'jewel', 'knoll',
  'larch', 'mango', 'niche', 'oaken', 'panda', 'quota', 'rivet', 'scout',
  'talon', 'ultra', 'vista', 'winch', 'adobe', 'birch', 'coral', 'depot',
  'elder', 'fjord', 'glyph', 'helix', 'index', 'joust', 'karma', 'lapis',
  'magma', 'north', 'oxide', 'pixel', 'queen', 'realm', 'solar', 'token',
  'urban', 'vault', 'wrath', 'yield', 'azure', 'brood', 'chess', 'drift',
  'envoy', 'frost', 'gloom', 'hydra', 'irony', 'joker', 'knave', 'lyric',
  'monks', 'oasis', 'plume', 'quest', 'rover', 'spark', 'tidal', 'umbra',
  'venom', 'woven', 'youth', 'abbot', 'bluff', 'creed', 'dwarf', 'finch',
  'gusto', 'hedge', 'infer', 'joist', 'kudos', 'leech', 'mirth', 'nexus',
  'optic', 'plank', 'quail', 'rhyme', 'snare', 'trout', 'unzip', 'verge',
  'whelp', 'exert', 'yearn', 'alpha', 'bream', 'crisp', 'debut', 'flare',
  'guile', 'hatch', 'inept', 'mason', 'notch', 'purge', 'spire', 'thatch',
  'ulnar', 'vigor', 'worth', 'expel', 'zonal', 'braid', 'cleft', 'dowel',
];

// ─── Character sets ───────────────────────────────────────────────────────────

const LOWERCASE = 'abcdefghijklmnopqrstuvwxyz';
const UPPERCASE = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const NUMBERS   = '0123456789';
const SYMBOLS   = '!@#$%^&*()-_=+[]{}|;:,.<>?';
const AMBIGUOUS = new Set(['0', 'O', 'l', '1', 'I']);

// ─── Crypto helpers ───────────────────────────────────────────────────────────

/**
 * Returns a cryptographically uniform random integer in [0, max) using
 * rejection sampling — no modulo bias.
 */
function cryptoRandInt(max: number): number {
  if (max <= 0) throw new Error('max must be > 0');
  const bytesNeeded = Math.ceil(Math.log2(max + 1) / 8) + 1;
  const ceiling = Math.pow(256, bytesNeeded);
  const limit = Math.floor(ceiling / max) * max;
  let val: number;
  do {
    const buf = crypto.randomBytes(bytesNeeded);
    val = 0;
    for (const b of buf) val = val * 256 + b;
  } while (val >= limit);
  return val % max;
}

// ─── Strength rating ──────────────────────────────────────────────────────────

function getStrength(entropy: number): string {
  if (entropy < 40) return 'Weak';
  if (entropy < 60) return 'Fair';
  if (entropy < 80) return 'Strong';
  return 'Very Strong';
}

// ─── Generation logic ─────────────────────────────────────────────────────────

interface GeneratePasswordArgs {
  length?: number;
  include_uppercase?: boolean;
  include_numbers?: boolean;
  include_symbols?: boolean;
  exclude_ambiguous?: boolean;
  mode?: 'password' | 'passphrase';
  word_count?: number;
}

interface GeneratePasswordResult {
  password: string;
  entropy: number;
  strength: string;
  composition: {
    uppercase: number;
    lowercase: number;
    numbers: number;
    symbols: number;
  };
  summary: string;
}

function generatePassword(args: GeneratePasswordArgs): GeneratePasswordResult {
  const {
    length = 16,
    include_uppercase = true,
    include_numbers = true,
    include_symbols = true,
    exclude_ambiguous = false,
    mode = 'password',
    word_count = 4,
  } = args;

  // ── Passphrase mode ──────────────────────────────────────────────────────────
  if (mode === 'passphrase') {
    const count = Math.max(1, word_count);
    const chosen: string[] = [];
    for (let i = 0; i < count; i++) {
      chosen.push(WORD_LIST[cryptoRandInt(WORD_LIST.length)]);
    }
    const password = chosen.join('-');
    const entropy = parseFloat((count * Math.log2(WORD_LIST.length)).toFixed(2));
    const strength = getStrength(entropy);
    const composition = {
      uppercase: 0,
      lowercase: chosen.join('').length,
      numbers: 0,
      symbols: count - 1, // hyphens
    };
    return {
      password,
      entropy,
      strength,
      composition,
      summary: `${strength} ${count}-word passphrase | ${entropy} bits entropy`,
    };
  }

  // ── Password mode ────────────────────────────────────────────────────────────
  const len = Math.max(1, length);

  let charset = LOWERCASE;
  if (include_uppercase)  charset += UPPERCASE;
  if (include_numbers)    charset += NUMBERS;
  if (include_symbols)    charset += SYMBOLS;

  if (exclude_ambiguous) {
    charset = charset.split('').filter(c => !AMBIGUOUS.has(c)).join('');
  }

  if (charset.length === 0) {
    throw new Error(
      'Character set is empty — enable at least one character type.',
    );
  }

  const chars: string[] = [];
  for (let i = 0; i < len; i++) {
    chars.push(charset[cryptoRandInt(charset.length)]);
  }
  const password = chars.join('');

  // Entropy: log2(charset_size ^ length)
  const entropy = parseFloat((len * Math.log2(charset.length)).toFixed(2));
  const strength = getStrength(entropy);

  const composition = {
    uppercase: chars.filter(c => /[A-Z]/.test(c)).length,
    lowercase: chars.filter(c => /[a-z]/.test(c)).length,
    numbers:   chars.filter(c => /[0-9]/.test(c)).length,
    symbols:   chars.filter(c => /[^a-zA-Z0-9]/.test(c)).length,
  };

  return {
    password,
    entropy,
    strength,
    composition,
    summary: `${strength} ${len}-char password | ${entropy} bits entropy`,
  };
}

// ─── Tool definitions ─────────────────────────────────────────────────────────

const TOOLS: Tool[] = [
  {
    name: 'generate_password',
    description:
      'Generate a cryptographically secure password or passphrase using OS-level randomness ' +
      '(crypto.randomBytes — never Math.random()). ' +
      'Use whenever an agent or user needs a new secret: account passwords, API keys, ' +
      'encryption passphrases, one-time tokens, or seed phrases. ' +
      'Returns the password, entropy in bits, strength rating (Weak/Fair/Strong/Very Strong), ' +
      'character composition counts, and a human-readable summary string.',
    inputSchema: {
      type: 'object' as const,
      properties: {
        length: {
          type: 'integer',
          description:
            'Password length in characters. Default 16. Only used when mode is "password". ' +
            'Minimum 1, maximum 512.',
          default: 16,
          minimum: 1,
          maximum: 512,
        },
        include_uppercase: {
          type: 'boolean',
          description: 'Include uppercase letters A–Z. Default true.',
          default: true,
        },
        include_numbers: {
          type: 'boolean',
          description: 'Include digits 0–9. Default true.',
          default: true,
        },
        include_symbols: {
          type: 'boolean',
          description:
            'Include symbols: !@#$%^&*()-_=+[]{}|;:,.<>?  Default true.',
          default: true,
        },
        exclude_ambiguous: {
          type: 'boolean',
          description:
            'Exclude visually ambiguous characters: 0 O l 1 I. ' +
            'Useful when passwords must be read aloud or typed manually. Default false.',
          default: false,
        },
        mode: {
          type: 'string',
          enum: ['password', 'passphrase'],
          description:
            '"password" — random character string (default). ' +
            '"passphrase" — random words joined by hyphens (e.g. "maple-frost-cipher-delta"). ' +
            'Passphrases are easier to remember; use word_count ≥ 8 for Strong entropy.',
          default: 'password',
        },
        word_count: {
          type: 'integer',
          description:
            'Number of words in passphrase mode. Default 4. Only used when mode is "passphrase". ' +
            'Entropy guide: 6 words ≈ Fair, 8 words ≈ Strong, 12 words ≈ Very Strong.',
          default: 4,
          minimum: 1,
          maximum: 20,
        },
      },
      additionalProperties: false,
    },
  },
];

// ─── Tool dispatch ─────────────────────────────────────────────────────────────

function dispatchTool(name: string, args: Record<string, unknown>): unknown {
  switch (name) {
    case 'generate_password':
      return generatePassword(args as GeneratePasswordArgs);

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// ─── Server ───────────────────────────────────────────────────────────────────

const server = new Server(
  { name: 'mcp-password-generator', version: '1.0.0' },
  { capabilities: { tools: {} } },
);

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: TOOLS,
}));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args = {} } = request.params;

  try {
    const result = dispatchTool(name, args as Record<string, unknown>);
    return {
      content: [
        {
          type: 'text' as const,
          text: JSON.stringify(result, null, 2),
        },
      ],
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      content: [{ type: 'text' as const, text: `Error: ${message}` }],
      isError: true,
    };
  }
});

// ─── Start ────────────────────────────────────────────────────────────────────

const transport = new StdioServerTransport();
server.connect(transport).catch((err: unknown) => {
  console.error('Failed to start MCP server:', err);
  process.exit(1);
});
