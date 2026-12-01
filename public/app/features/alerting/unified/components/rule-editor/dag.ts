import { compact, memoize, reject, uniq } from 'lodash';

import { type Edge, Graph, type Node } from 'app/core/utils/dag';
import { isExpressionQuery } from 'app/features/expressions/guards';
import { type ExpressionQuery, ExpressionQueryType } from 'app/features/expressions/types';
import { type AlertQuery } from 'app/types/unified-alerting-dto';

/**
 * Turn the array of alert queries (this means data queries and expressions)
 * in to a DAG, a directed acyclical graph
 */
export function createDagFromQueries(queries: AlertQuery[]): Graph {
  const graph = new Graph();

  // collect link errors in here so we can throw a single error with all nodes that failed to link
  const linkErrors: LinkError[] = [];

  const nodes = queries.map((query) => query.refId);
  graph.createNodes(nodes);

  queries.forEach((query) => {
    if (!isExpressionQuery(query.model)) {
      return;
    }
    const source = query.refId;

    // some expressions have multiple targets (like the math expression)
    const targets = getTargets(query.model);

    targets.forEach((target) => {
      if (source && target) {
        try {
          graph.link(target, source);
        } catch (error) {
          linkErrors.push({ source, target, error });
        }
      }
    });
  });

  if (linkErrors.length > 0) {
    throw new DAGError('failed to create DAG from queries', { cause: linkErrors });
  }

  return graph;
}

/**
 * This function attempts to create a "clean" DAG where only the nodes that successfully link are left
 * ⚠️ This is a recursive function and very expensive for larger DAGs or large amount of queries
 */
export function createDAGFromQueriesSafe(
  queries: AlertQuery[],
  collectedLinkErrors: LinkError[] = []
): [Graph, LinkError[]] {
  try {
    return [createDagFromQueries(queries), collectedLinkErrors];
  } catch (error) {
    if (error instanceof DAGError) {
      const linkErrors = error.cause;
      collectedLinkErrors.push(...linkErrors);

      const updatedQueries = reject(queries, (query) =>
        linkErrors.some((linkError) => linkError.source === query.refId)
      );

      return createDAGFromQueriesSafe(updatedQueries, collectedLinkErrors);
    }
  }

  return [new Graph(), collectedLinkErrors];
}

export interface LinkError {
  source: string;
  target: string;
  error: unknown;
}

/** DAGError subclass, this is just a regular error but with LinkError[] as the cause */
export class DAGError extends Error {
  constructor(message: string, options: { cause: LinkError[] }) {
    super(message, options);
    this.cause = options?.cause ?? [];
  }

  cause: LinkError[];
}

export function getTargets(model: ExpressionQuery) {
  const isMathExpression = model.type === ExpressionQueryType.math;
  const isClassicCondition = model.type === ExpressionQueryType.classic;
  const isSqlExpression = model.type === ExpressionQueryType.sql;

  if (isMathExpression) {
    return parseRefsFromMathExpression(model.expression ?? '');
  }
  if (isClassicCondition) {
    return model.conditions?.map((c) => c.query.params[0]) ?? [];
  }
  if (isSqlExpression) {
    return parseRefsFromSqlExpression(model.expression ?? '');
  }
  return [model.expression];
}

/**
 * parse an expression like "$A > $B" or "${FOO BAR} > 0" to an array of refIds
 */
export function parseRefsFromMathExpression(input: string): string[] {
  // we'll use two regular expressions, one for "${var}" and one for "$var"
  const r1 = new RegExp(/\$\{(?<var>[a-zA-Z0-9_ ]+?)\}/gm);
  const r2 = new RegExp(/\$(?<var>[a-zA-Z0-9_]+)/gm);

  const m1 = Array.from(input.matchAll(r1)).map((m) => m.groups?.var);
  const m2 = Array.from(input.matchAll(r2)).map((m) => m.groups?.var);

  return compact(uniq([...m1, ...m2]));
}

export function parseRefsFromSqlExpression(input: string): string[] {
  if (!input) {
    return [];
  }
  // Remove any comment lines
  const lines = input.split('\n');
  const nonCommentLines = lines.filter((line) => !line.trim().startsWith('--'));
  const noComments = removeBlockComments(nonCommentLines.join(' '));

  // Normalize whitespace after removing comments so they leave no runs of spaces behind
  const query = noComments.replace(/\s+/g, ' ');

  // Extract CTE names to exclude them from table references
  const cteNames = parseCteNames(query);

  const tableMatches = [];

  for (const fromClause of parseFromClauses(query)) {
    // Handle comma-separated tables
    const tables = fromClause
      .trim()
      .split(',')
      .map((t) => t.trim());
    for (const table of tables) {
      tableMatches.push(cleanTableName(table));
    }
  }

  // Extract tables after JOIN - case insensitive with /i flag
  const joinRegex = /join\s+([a-zA-Z0-9_."]+)/gi;

  for (const match of query.matchAll(joinRegex)) {
    tableMatches.push(cleanTableName(match[1]));
  }

  // Filter out CTE names - they're local definitions, not external references
  const externalRefs = tableMatches.filter((table) => !cteNames.has(table.toLowerCase()));

  return compact(uniq(externalRefs));
}

/**
 * Parse CTE (Common Table Expression) names from a SQL query.
 * CTEs are defined with: WITH cte_name AS (...), another_cte AS (...)
 */
function parseCteNames(query: string): Set<string> {
  const cteNames = new Set<string>();

  const withClause = getWithClause(query);

  if (withClause === undefined) {
    return cteNames;
  }

  for (const name of parseCteDefinitionNames(withClause)) {
    cteNames.add(name.replace(/['"]/g, '').toLowerCase());
  }

  return cteNames;
}

// The SQL helpers below scan by hand instead of using regular expressions: the expression text is
// user-controlled and parsed while the rule editor renders, and backtracking patterns over it take
// quadratic time.

const FROM_CLAUSE_TERMINATORS = ['join', 'where', 'group', 'having', 'order', 'limit', 'on', 'select'];

function isWhitespace(char: string | undefined): boolean {
  return char !== undefined && /\s/.test(char);
}

function isIdentifierChar(char: string | undefined): boolean {
  return char !== undefined && /[a-zA-Z0-9_]/.test(char);
}

function skipWhitespace(text: string, index: number): number {
  while (index < text.length && isWhitespace(text[index])) {
    index++;
  }
  return index;
}

// ASCII case-insensitive comparison, `word` must be lowercase
function hasWordAt(text: string, index: number, word: string): boolean {
  if (index + word.length > text.length) {
    return false;
  }
  for (let i = 0; i < word.length; i++) {
    const code = text.charCodeAt(index + i);
    const lowerCode = code >= 65 && code <= 90 ? code + 32 : code;
    if (lowerCode !== word.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

function removeBlockComments(text: string): string {
  const parts: string[] = [];
  let position = 0;

  while (position < text.length) {
    const start = text.indexOf('/*', position);
    if (start === -1) {
      break;
    }
    const end = text.indexOf('*/', start + 2);
    if (end === -1) {
      break;
    }
    parts.push(text.slice(position, start));
    position = end + 2;
  }

  parts.push(text.slice(position));
  return parts.join('');
}

/**
 * Returns the text following each FROM, up to the next clause keyword, closing parenthesis or end of the query.
 * A FROM that reaches a semicolon before any of those yields nothing.
 */
function parseFromClauses(query: string): string[] {
  const clauses: string[] = [];
  let position = 0;

  while (position < query.length) {
    if (!hasWordAt(query, position, 'from') || !isWhitespace(query[position + 4])) {
      position++;
      continue;
    }

    const clauseStart = skipWhitespace(query, position + 4);
    const clause = scanFromClause(query, clauseStart);

    if (clause.end === undefined) {
      // every FROM between here and the semicolon would stop at the same semicolon
      position = clause.next;
      continue;
    }

    clauses.push(query.slice(clauseStart, clause.end));
    position = clause.next;
  }

  return clauses;
}

function scanFromClause(query: string, start: number): { end?: number; next: number } {
  let cursor = start;

  while (cursor < query.length) {
    const char = query[cursor];

    if (char === ';') {
      return { next: cursor + 1 };
    }
    if (char === ')') {
      return { end: cursor, next: cursor + 1 };
    }
    if (isWhitespace(char)) {
      const wordStart = skipWhitespace(query, cursor);
      const keyword = FROM_CLAUSE_TERMINATORS.find((terminator) => hasWordAt(query, wordStart, terminator));
      if (keyword) {
        return { end: cursor, next: wordStart + keyword.length };
      }
      cursor = wordStart;
      continue;
    }
    cursor++;
  }

  return { end: query.length, next: query.length };
}

/**
 * Returns the CTE definitions of a query starting with WITH (or WITH RECURSIVE), up to the main SELECT.
 */
function getWithClause(query: string): string | undefined {
  const withStart = skipWhitespace(query, 0);
  if (!hasWordAt(query, withStart, 'with') || !isWhitespace(query[withStart + 4])) {
    return undefined;
  }

  const afterWith = skipWhitespace(query, withStart + 4);

  if (hasWordAt(query, afterWith, 'recursive') && isWhitespace(query[afterWith + 9])) {
    const afterRecursive = skipWhitespace(query, afterWith + 9);
    const selectIndex = findMainSelect(query, afterRecursive);
    if (selectIndex !== -1) {
      return query.slice(afterRecursive, selectIndex);
    }
  }

  const selectIndex = findMainSelect(query, afterWith);
  return selectIndex === -1 ? undefined : query.slice(afterWith, selectIndex);
}

// Index of the first whitespace at or after `start` that is followed by SELECT and another whitespace
function findMainSelect(query: string, start: number): number {
  let cursor = start;

  while (cursor < query.length) {
    if (!isWhitespace(query[cursor])) {
      cursor++;
      continue;
    }
    const wordStart = skipWhitespace(query, cursor);
    if (hasWordAt(query, wordStart, 'select') && isWhitespace(query[wordStart + 6])) {
      return cursor;
    }
    cursor = wordStart;
  }

  return -1;
}

/**
 * CTE names appear before the "AS" keyword followed by an opening paren.
 * This handles: cte_name AS (, "quoted_name" AS (, 'quoted_name' AS (
 */
function parseCteDefinitionNames(withClause: string): string[] {
  const names: string[] = [];
  let position = 0;

  while (position < withClause.length) {
    const char = withClause[position];
    let nameEnd: number | undefined;

    if (isIdentifierChar(char)) {
      nameEnd = position;
      while (isIdentifierChar(withClause[nameEnd])) {
        nameEnd++;
      }
    } else if (char === '"' || char === "'") {
      const closingQuote = withClause.indexOf(char, position + 1);
      if (closingQuote > position + 1) {
        nameEnd = closingQuote + 1;
      }
    }

    if (nameEnd === undefined) {
      position++;
      continue;
    }

    const afterParen = skipAsParen(withClause, nameEnd);
    if (afterParen !== -1) {
      names.push(withClause.slice(position, nameEnd));
      position = afterParen;
    } else if (isIdentifierChar(char)) {
      // a shorter suffix of the same identifier is followed by the same text, so it cannot match either
      position = nameEnd;
    } else {
      position++;
    }
  }

  return names;
}

// Index just past a following `<whitespace>AS<optional whitespace>(`, or -1 if there is none
function skipAsParen(text: string, index: number): number {
  if (!isWhitespace(text[index])) {
    return -1;
  }
  const asStart = skipWhitespace(text, index);
  if (!hasWordAt(text, asStart, 'as')) {
    return -1;
  }
  const parenIndex = skipWhitespace(text, asStart + 2);
  return text[parenIndex] === '(' ? parenIndex + 1 : -1;
}

// Helper function to clean table names
function cleanTableName(tableName: string): string {
  // Remove quotes and parentheses
  let name = tableName.replace(/['"()]/g, '');

  // Remove alias if present (both "AS alias" and "alias" forms)
  if (name.includes(' as ')) {
    name = name.split(' as ')[0];
  } else if (name.includes(' ')) {
    name = name.split(' ')[0];
  }

  // Extract table name from schema.table format
  if (name.includes('.')) {
    name = name.split('.').pop() || '';
  }

  return name.trim();
}

export const getOriginOfRefId = memoize(_getOriginsOfRefId, (refId, graph) => refId + fingerprintGraph(graph));
export const getDescendants = memoize(_getDescendants, (refId, graph) => refId + fingerprintGraph(graph));

export function _getOriginsOfRefId(refId: string, graph: Graph): string[] {
  const node = graph.getNode(refId);
  if (!node) {
    return [];
  }

  const origins: Node[] = [];

  // recurse through "node > inputEdges > inputNode"
  function findParentNode(node: Node) {
    const inputEdges = node.inputEdges;

    if (inputEdges.length > 0) {
      inputEdges.forEach((edge) => {
        if (edge.inputNode) {
          findParentNode(edge.inputNode);
        }
      });
    } else {
      origins.push(node);
    }
  }

  findParentNode(node);

  return origins.map((origin) => origin.name);
}

// get all children (and children's children etc) from a given node
export function _getDescendants(refId: string, graph: Graph): string[] {
  const node = graph.getNode(refId);
  if (!node) {
    return [];
  }

  const descendants: Node[] = [];

  // recurse through "node > outputEdges > outputNode"
  function findChildNode(node: Node) {
    const outputEdges = node.outputEdges;

    outputEdges.forEach((edge) => {
      if (edge.outputNode) {
        descendants.push(edge.outputNode);
        findChildNode(edge.outputNode);
      }
    });
  }

  findChildNode(node);

  return descendants.map((descendant) => descendant.name);
}

// create a unique fingerprint of the DAG
export function fingerprintGraph(graph: Graph) {
  return Object.keys(graph.nodes)
    .map((name) => {
      const n = graph.nodes[name];
      const outputEdges = n.outputEdges.map((e: Edge) => e.outputNode?.name).join(', ');
      const inputEdges = n.inputEdges.map((e: Edge) => e.inputNode?.name).join(', ');
      return `${n.name}:${outputEdges}:${inputEdges}`;
    })
    .join(' ');
}
