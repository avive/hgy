// Content collection for the docs site. Extends Starlight's schema with the required
// front matter from docs/agent-docs-site-spec.md §4.
import { defineCollection } from 'astro:content';
import { z } from 'astro/zod';
import { docsLoader } from '@astrojs/starlight/loaders';
import { docsSchema } from '@astrojs/starlight/schema';

const kind = z.enum([
	'endpoint',
	'cli-command',
	'mcp-tool',
	'error',
	'schema',
	'guide',
	'concept',
	'index',
]);

export const collections = {
	docs: defineCollection({
		loader: docsLoader(),
		schema: docsSchema({
			extend: z.object({
				kind,
				status: z.enum(['stable', 'beta', 'deprecated', 'planned']).optional(),
				since: z.string().optional(),
				// The releases a hand-written guide needs (spec §10.3): printed as its "Needs" line.
				requires: z.object({ server: z.string().regex(/^\d+\.\d+\.\d+$/), hgy: z.string().regex(/^\d+\.\d+\.\d+$/) }).strict().optional(),
				source: z.enum(['generated', 'hand-written']).default('hand-written'),
				last_generated: z.string().optional(),
				// Verification status shown on agent-app guide pages (design doc 17 §6).
				tested: z.enum(['yes', 'partly', 'no']).optional(),
				tested_on: z.string().optional(),
				tested_with: z.string().optional(),
			}),
		}),
	}),
};
