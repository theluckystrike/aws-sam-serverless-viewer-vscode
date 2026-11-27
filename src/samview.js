'use strict';
// Offline static parser for AWS SAM template.yaml, serverless.yml and samconfig.toml.
// Zero network calls, zero CLI execution, plain JavaScript.

const DEPRECATED_RUNTIMES = new Set([
  'nodejs10.x', 'nodejs12.x', 'nodejs14.x', 'nodejs16.x', 'nodejs18.x',
  'python2.7', 'python3.6', 'python3.7', 'python3.8', 'python3.9',
  'dotnetcore2.1', 'dotnetcore3.1', 'dotnet6',
  'go1.x', 'ruby2.5', 'ruby2.7', 'java8', 'provided',
]);

const SECRET_KEY_RE = /(SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|JWT_KEY|DB_PASS)/i;

function unquote(v) {
  const s = String(v == null ? '' : v).trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  return s;
}

function stripInlineComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function detectFormat(text, fileName = '') {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.toml') || lower.includes('samconfig')) return 'AWS SAM Config';
  if (lower.startsWith('serverless.')) return 'Serverless Framework';
  if (/^\s*Transform\s*:\s*['"]?AWS::Serverless/m.test(text) || /^\s*AWSTemplateFormatVersion\s*:/m.test(text)) {
    return 'AWS SAM Template';
  }
  if (/^\s*service\s*:/m.test(text) && /^\s*provider\s*:/m.test(text)) {
    return 'Serverless Framework';
  }
  if (/^\s*\[[^\]]+\.deploy\.parameters\]/m.test(text) || /^\s*version\s*=\s*0\.1/m.test(text)) {
    return 'AWS SAM Config';
  }
  return 'AWS SAM Template';
}

function addFinding(findings, f) {
  findings.push({
    severity: f.severity || 'warning',
    category: f.category || 'Security',
    rule: f.rule,
    line: f.line || 1,
    target: f.target || '',
    message: f.message,
  });
}

function isDynamicSecretValue(val) {
  const v = String(val || '').trim();
  if (!v) return true;
  if (/^(!Ref|!Sub|!GetAtt|!ImportValue|\$\{|ssm:|secretsmanager:|resolve:)/i.test(v)) return true;
  if (/^\{\{resolve:/i.test(v)) return true;
  return false;
}

function parseSamConfigToml(text, lines, findings) {
  const functions = [];
  const routes = [];
  const iam = [];
  const envVars = [];
  const rows = [];
  const meta = { format: 'AWS SAM Config', stackName: '', region: '', service: '' };
  let section = 'root';

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const clean = stripInlineComment(lines[i]).trim();
    if (!clean) continue;
    const secMatch = clean.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      section = secMatch[1].trim();
      continue;
    }
    const kv = clean.match(/^([A-Za-z0-9_.-]+)\s*=\s*(.+)$/);
    if (!kv) continue;
    const key = kv[1];
    const val = unquote(kv[2]);
    if (key === 'stack_name' && !meta.stackName) meta.stackName = val;
    if (key === 'region' && !meta.region) meta.region = val;

    const itemFindings = [];
    if (key === 'confirm_changeset' && val.toLowerCase() === 'false') {
      const f = {
        severity: 'warning',
        category: 'Deploy',
        rule: 'sam-unconfirmed-deploy',
        line: lineNo,
        target: `${section}.${key}`,
        message: 'confirm_changeset is false; deployments apply CloudFormation changes without interactive approval.',
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    if (key === 'capabilities' && /CAPABILITY_NAMED_IAM|CAPABILITY_IAM/i.test(val)) {
      const f = {
        severity: 'warning',
        category: 'IAM',
        rule: 'sam-iam-capability',
        line: lineNo,
        target: `${section}.${key}`,
        message: `Deployment enables ${val}, allowing stack creation or modification of IAM roles and policies.`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
      iam.push({
        line: lineNo,
        scope: section,
        effect: 'Allow',
        action: val,
        resource: meta.stackName || section,
        risk: 'review',
      });
    }
    if (SECRET_KEY_RE.test(key) && !isDynamicSecretValue(val)) {
      const f = {
        severity: 'error',
        category: 'Secrets',
        rule: 'plaintext-secret-env',
        line: lineNo,
        target: `${section}.${key}`,
        message: `Hardcoded secret-like parameter "${key}" in samconfig.toml.`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }

    envVars.push({
      line: lineNo,
      scope: section,
      name: key,
      value: val,
      risk: itemFindings.length ? 'review' : 'ok',
    });
    rows.push({
      index: rows.length + 1,
      line: lineNo,
      name: key,
      section,
      kind: key === 'capabilities' ? 'iam' : 'env',
      target: section,
      detail: val,
      badge: key === 'capabilities' ? 'IAM CAPABILITY' : 'SAM PARAM',
      risk: itemFindings.some((x) => x.severity === 'error') ? 'error' : (itemFindings.length ? 'warning' : 'ok'),
      errorCount: itemFindings.filter((x) => x.severity === 'error').length,
      warningCount: itemFindings.filter((x) => x.severity === 'warning').length,
      raw: lines[i],
      findings: itemFindings,
      attrs: [
        { key: 'Section', value: section },
        { key: 'Parameter', value: key },
        { key: 'Value', value: val },
      ],
    });
  }

  return { meta, functions, routes, iam, envVars, rows };
}

function parseSamOrServerlessYaml(text, lines, format, findings) {
  const functions = [];
  const routes = [];
  const iam = [];
  const envVars = [];
  const rows = [];
  const meta = { format, service: '', runtime: '', region: '', stage: '', transform: '' };

  const indentOf = (s) => (s.match(/^(\s*)/) || ['', ''])[1].length;

  // Quick metadata scan
  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripInlineComment(lines[i]);
    if (!clean.trim()) continue;
    const ind = indentOf(clean);
    const kv = clean.trim().match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    if (!kv) continue;
    const [, k, rawV] = kv;
    const v = unquote(rawV);
    if (ind === 0 && k === 'service' && v) meta.service = v;
    if (ind === 0 && k === 'Transform' && v) meta.transform = v;
    if (k === 'Runtime' && !meta.runtime && v) meta.runtime = v;
    if (k === 'runtime' && !meta.runtime && v) meta.runtime = v;
    if (k === 'region' && !meta.region && v) meta.region = v;
    if (k === 'stage' && !meta.stage && v) meta.stage = v;
  }

  // Block-level parser using indentation stack
  const stack = [];
  let currentFn = null;
  let currentEvent = null;
  let currentStmt = null;
  let inIamBlock = false;
  let iamIndent = -1;
  let inEnvBlock = false;
  let envIndent = -1;
  let envScope = 'Global';
  let inEventsBlock = false;
  let eventsIndent = -1;

  function flushStmt() {
    if (!currentStmt) return;
    const acts = currentStmt.actions.length ? currentStmt.actions : (currentStmt.action ? [currentStmt.action] : []);
    const ress = currentStmt.resources.length ? currentStmt.resources : (currentStmt.resource ? [currentStmt.resource] : []);
    if (!acts.length && !ress.length) {
      currentStmt = null;
      return;
    }
    const actionStr = acts.join(', ') || '(unspecified)';
    const resStr = ress.join(', ') || '(unspecified)';
    const eff = currentStmt.effect || 'Allow';
    const itemFindings = [];
    const hasWildcardAction = acts.some((a) => a === '*' || a === '*:*' || /:\*$/.test(a));
    const hasWildcardRes = ress.some((r) => r === '*');
    if (eff.toLowerCase() === 'allow' && hasWildcardAction) {
      const f = {
        severity: 'error',
        category: 'IAM',
        rule: 'iam-wildcard-action',
        line: currentStmt.line,
        target: currentStmt.scope,
        message: `Wildcard IAM Action (${actionStr}) grants overly broad permissions in ${currentStmt.scope}.`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    if (eff.toLowerCase() === 'allow' && hasWildcardRes) {
      const f = {
        severity: 'warning',
        category: 'IAM',
        rule: 'iam-wildcard-resource',
        line: currentStmt.line,
        target: currentStmt.scope,
        message: `Wildcard IAM Resource ("*") in ${currentStmt.scope} allows access across all resources.`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    const entry = {
      line: currentStmt.line,
      scope: currentStmt.scope,
      effect: eff,
      action: actionStr,
      resource: resStr,
      risk: itemFindings.length ? 'review' : 'ok',
    };
    iam.push(entry);
    rows.push({
      index: rows.length + 1,
      line: currentStmt.line,
      name: `${eff} ${actionStr}`,
      section: currentStmt.scope,
      kind: 'iam',
      target: resStr,
      detail: `${eff} on ${resStr}`,
      badge: 'IAM POLICY',
      risk: itemFindings.some((x) => x.severity === 'error') ? 'error' : (itemFindings.length ? 'warning' : 'ok'),
      errorCount: itemFindings.filter((x) => x.severity === 'error').length,
      warningCount: itemFindings.filter((x) => x.severity === 'warning').length,
      raw: currentStmt.rawLines.join('\n'),
      findings: itemFindings,
      attrs: [
        { key: 'Scope', value: currentStmt.scope },
        { key: 'Effect', value: eff },
        { key: 'Action', value: actionStr },
        { key: 'Resource', value: resStr },
      ],
    });
    currentStmt = null;
  }

  function flushEvent() {
    if (!currentEvent) return;
    const itemFindings = [];
    const isHttp = /^(Api|HttpApi|http|httpApi)$/i.test(currentEvent.type);
    if (isHttp && !currentEvent.auth) {
      const f = {
        severity: 'warning',
        category: 'API Auth',
        rule: 'public-api-no-auth',
        line: currentEvent.line,
        target: `${currentEvent.fnName}:${currentEvent.path || currentEvent.name}`,
        message: `HTTP route ${currentEvent.method} ${currentEvent.path} on ${currentEvent.fnName} has no authorizer configured.`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    if (currentEvent.corsWildcard) {
      const f = {
        severity: 'warning',
        category: 'API Security',
        rule: 'wildcard-cors',
        line: currentEvent.line,
        target: `${currentEvent.fnName}:${currentEvent.path || currentEvent.name}`,
        message: `Wildcard CORS enabled on ${currentEvent.fnName} (${currentEvent.path || currentEvent.name}).`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    const routeEntry = {
      line: currentEvent.line,
      fnName: currentEvent.fnName,
      name: currentEvent.name,
      type: currentEvent.type,
      method: currentEvent.method || (isHttp ? 'ANY' : currentEvent.type.toUpperCase()),
      path: currentEvent.path || currentEvent.source || currentEvent.name,
      auth: currentEvent.auth || (isHttp ? 'None (Public)' : 'IAM / Event'),
      risk: itemFindings.length ? 'review' : 'ok',
    };
    routes.push(routeEntry);
    rows.push({
      index: rows.length + 1,
      line: currentEvent.line,
      name: `${routeEntry.method} ${routeEntry.path}`,
      section: currentEvent.fnName,
      kind: 'route',
      target: routeEntry.type,
      detail: `Auth: ${routeEntry.auth}`,
      badge: isHttp ? 'API ROUTE' : 'TRIGGER',
      risk: itemFindings.length ? 'warning' : 'ok',
      errorCount: 0,
      warningCount: itemFindings.length,
      raw: currentEvent.rawLines.join('\n'),
      findings: itemFindings,
      attrs: [
        { key: 'Function', value: currentEvent.fnName },
        { key: 'Event Type', value: routeEntry.type },
        { key: 'Method', value: routeEntry.method },
        { key: 'Path / Source', value: routeEntry.path },
        { key: 'Authorizer', value: routeEntry.auth },
      ],
    });
    currentEvent = null;
  }

  function flushFn() {
    flushEvent();
    flushStmt();
    if (!currentFn) return;
    const rt = currentFn.runtime || meta.runtime || '(inherited)';
    const itemFindings = [];
    if (DEPRECATED_RUNTIMES.has(rt.toLowerCase())) {
      const f = {
        severity: 'error',
        category: 'Runtime',
        rule: 'deprecated-lambda-runtime',
        line: currentFn.line,
        target: currentFn.name,
        message: `Lambda function "${currentFn.name}" uses deprecated or EOL runtime "${rt}".`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    const timeoutNum = Number(currentFn.timeout);
    if (Number.isFinite(timeoutNum) && timeoutNum >= 600) {
      const f = {
        severity: 'warning',
        category: 'Reliability',
        rule: 'excessive-timeout',
        line: currentFn.line,
        target: currentFn.name,
        message: `Lambda function "${currentFn.name}" sets timeout to ${timeoutNum}s (>= 600s); check for runaway execution costs.`,
      };
      addFinding(findings, f);
      itemFindings.push(f);
    }
    const fnEntry = {
      line: currentFn.line,
      name: currentFn.name,
      resourceType: currentFn.resourceType,
      runtime: rt,
      handler: currentFn.handler || '(not set)',
      memory: currentFn.memory || '128 MB (default)',
      timeout: currentFn.timeout ? `${currentFn.timeout}s` : '3s (default)',
      arch: currentFn.arch || 'x86_64',
      risk: itemFindings.length ? 'review' : 'ok',
    };
    functions.push(fnEntry);
    rows.push({
      index: rows.length + 1,
      line: currentFn.line,
      name: currentFn.name,
      section: currentFn.resourceType,
      kind: 'function',
      target: rt,
      detail: `${fnEntry.handler} · ${fnEntry.memory} · ${fnEntry.timeout}`,
      badge: 'LAMBDA',
      risk: itemFindings.some((x) => x.severity === 'error') ? 'error' : (itemFindings.length ? 'warning' : 'ok'),
      errorCount: itemFindings.filter((x) => x.severity === 'error').length,
      warningCount: itemFindings.filter((x) => x.severity === 'warning').length,
      raw: currentFn.rawLines.slice(0, 24).join('\n'),
      findings: itemFindings,
      attrs: [
        { key: 'Function', value: currentFn.name },
        { key: 'Type', value: currentFn.resourceType },
        { key: 'Runtime', value: rt },
        { key: 'Handler', value: fnEntry.handler },
        { key: 'Memory', value: fnEntry.memory },
        { key: 'Timeout', value: fnEntry.timeout },
        { key: 'Architecture', value: fnEntry.arch },
      ],
    });
    currentFn = null;
  }

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const clean = stripInlineComment(rawLine);
    if (!clean.trim()) continue;
    const ind = indentOf(clean);
    const trimmed = clean.trim();

    while (stack.length && stack[stack.length - 1].indent >= ind) {
      stack.pop();
    }

    if (inEnvBlock && ind <= envIndent) inEnvBlock = false;
    if (inIamBlock && ind <= iamIndent) {
      flushStmt();
      inIamBlock = false;
    }
    if (inEventsBlock && ind <= eventsIndent) {
      flushEvent();
      inEventsBlock = false;
    }

    // Track current function raw lines
    if (currentFn && ind > currentFn.indent) {
      currentFn.rawLines.push(rawLine);
    } else if (currentFn && ind <= currentFn.indent) {
      flushFn();
    }

    const parent = stack.length ? stack[stack.length - 1] : null;
    const isListItem = trimmed.startsWith('- ');
    const body = isListItem ? trimmed.slice(2).trim() : trimmed;
    const kv = body.match(/^([A-Za-z0-9_.-]+)\s*:\s*(.*)$/);
    const key = kv ? kv[1] : '';
    const val = kv ? unquote(kv[2]) : '';

    // Detect CORS wildcard anywhere in Globals / Api
    if (key === 'AllowOrigin' && (val === "'*'" || val === '*' || val === '"*"')) {
      addFinding(findings, {
        severity: 'warning',
        category: 'API Security',
        rule: 'wildcard-cors',
        line: lineNo,
        target: currentFn ? currentFn.name : 'Globals.Api.Cors',
        message: 'Wildcard CORS AllowOrigin ("*") allows cross-origin requests from any domain.',
      });
    }

    // Detect SAM Resources -> Function
    if (format === 'AWS SAM Template' && parent && parent.key === 'Resources' && kv && !val) {
      // Peek ahead to see Type: AWS::Serverless::Function or AWS::Lambda::Function
      let rType = '';
      for (let j = i + 1; j < Math.min(lines.length, i + 10); j += 1) {
        const nc = stripInlineComment(lines[j]);
        if (!nc.trim()) continue;
        if (indentOf(nc) <= ind) break;
        const tm = nc.trim().match(/^Type\s*:\s*(.+)$/);
        if (tm) { rType = unquote(tm[1]); break; }
      }
      if (/^AWS::(Serverless|Lambda)::Function$/i.test(rType)) {
        flushFn();
        currentFn = {
          line: lineNo,
          indent: ind,
          name: key,
          resourceType: rType,
          runtime: '',
          handler: '',
          memory: '',
          timeout: '',
          arch: '',
          rawLines: [rawLine],
        };
      }
    }

    // Detect Serverless Framework functions -> <fnName>
    if (format === 'Serverless Framework' && parent && parent.key === 'functions' && kv && !val) {
      flushFn();
      currentFn = {
        line: lineNo,
        indent: ind,
        name: key,
        resourceType: 'Serverless Function',
        runtime: '',
        handler: '',
        memory: '',
        timeout: '',
        arch: '',
        rawLines: [rawLine],
      };
    }

    // Function properties
    if (currentFn && kv) {
      if (key === 'Runtime' || key === 'runtime') currentFn.runtime = val;
      if (key === 'Handler' || key === 'handler') currentFn.handler = val;
      if (key === 'MemorySize' || key === 'memorySize') currentFn.memory = `${val} MB`;
      if (key === 'Timeout' || key === 'timeout') currentFn.timeout = val;
      if (key === 'Architectures' || key === 'architecture') currentFn.arch = val || 'arm64/x86_64';
    }

    // Events / Triggers block
    if (kv && (key === 'Events' || key === 'events') && currentFn) {
      inEventsBlock = true;
      eventsIndent = ind;
      stack.push({ key, indent: ind });
      continue;
    }

    if (inEventsBlock && currentFn) {
      if (format === 'AWS SAM Template' && ind === eventsIndent + 2 && kv && !val) {
        flushEvent();
        currentEvent = {
          line: lineNo,
          fnName: currentFn.name,
          name: key,
          type: 'Event',
          method: '',
          path: '',
          source: '',
          auth: '',
          corsWildcard: false,
          rawLines: [rawLine],
        };
      } else if (format === 'Serverless Framework' && isListItem && kv && /^(http|httpApi|sqs|sns|s3|schedule|eventBridge|stream)$/i.test(key)) {
        flushEvent();
        currentEvent = {
          line: lineNo,
          fnName: currentFn.name,
          name: key,
          type: key,
          method: '',
          path: val && !val.startsWith('{') ? val : '',
          source: val || '',
          auth: '',
          corsWildcard: false,
          rawLines: [rawLine],
        };
      } else if (currentEvent) {
        currentEvent.rawLines.push(rawLine);
        if (kv) {
          if (key === 'Type') currentEvent.type = val;
          if (key === 'Path' || key === 'path') currentEvent.path = val;
          if (key === 'Method' || key === 'method') currentEvent.method = val.toUpperCase();
          if (key === 'Queue' || key === 'Topic' || key === 'Bucket' || key === 'Schedule' || key === 'arn' || key === 'rate') {
            currentEvent.source = val || currentEvent.source;
          }
          if ((key === 'Authorizer' || key === 'authorizer' || key === 'Auth') && val && val.toLowerCase() !== 'none') {
            currentEvent.auth = val;
          }
          if (key === 'cors' && val.toLowerCase() === 'true') {
            currentEvent.corsWildcard = true;
          }
        }
      }
    }

    // IAM Policies / Statements block
    if (kv && /^(Policies|Statement|iamRoleStatements|statements)$/i.test(key)) {
      inIamBlock = true;
      iamIndent = ind;
      stack.push({ key, indent: ind });
      continue;
    }

    if (inIamBlock) {
      const scope = currentFn ? currentFn.name : (meta.service || 'Provider IAM');
      if (isListItem && (key === 'Effect' || key === 'Action' || key === 'Resource' || key === 'Sid')) {
        flushStmt();
        currentStmt = {
          line: lineNo,
          scope,
          effect: 'Allow',
          action: '',
          resource: '',
          actions: [],
          resources: [],
          lastField: '',
          rawLines: [rawLine],
        };
      } else if (isListItem && !kv && body && !currentStmt) {
        // SAM managed policy name like - S3ReadPolicy: or - AmazonDynamoDBFullAccess
        iam.push({
          line: lineNo,
          scope,
          effect: 'Allow',
          action: body,
          resource: 'Managed / SAM Policy',
          risk: /FullAccess|AdministratorAccess/i.test(body) ? 'review' : 'ok',
        });
        const itemFindings = [];
        if (/AdministratorAccess/i.test(body)) {
          const f = {
            severity: 'error',
            category: 'IAM',
            rule: 'iam-wildcard-action',
            line: lineNo,
            target: scope,
            message: `Managed policy "${body}" grants administrator privileges to ${scope}.`,
          };
          addFinding(findings, f);
          itemFindings.push(f);
        }
        rows.push({
          index: rows.length + 1,
          line: lineNo,
          name: body,
          section: scope,
          kind: 'iam',
          target: 'Managed Policy',
          detail: body,
          badge: 'IAM POLICY',
          risk: itemFindings.length ? 'error' : 'ok',
          errorCount: itemFindings.length,
          warningCount: 0,
          raw: rawLine,
          findings: itemFindings,
          attrs: [
            { key: 'Scope', value: scope },
            { key: 'Policy', value: body },
          ],
        });
      }

      if (currentStmt) {
        currentStmt.rawLines.push(rawLine);
        const kl = kv ? key.toLowerCase() : '';
        if (kv && /^(effect|action|resource|sid|principal|condition)$/i.test(kl)) {
          if (kl === 'effect') currentStmt.effect = val;
          else if (kl === 'action') {
            currentStmt.lastField = 'action';
            if (val && !val.startsWith('[')) currentStmt.actions.push(val);
            else if (val.startsWith('[')) {
              val.slice(1, -1).split(',').map(unquote).filter(Boolean).forEach((x) => currentStmt.actions.push(x));
            }
          } else if (kl === 'resource') {
            currentStmt.lastField = 'resource';
            if (val && !val.startsWith('[')) currentStmt.resources.push(val);
            else if (val.startsWith('[')) {
              val.slice(1, -1).split(',').map(unquote).filter(Boolean).forEach((x) => currentStmt.resources.push(x));
            }
          }
        } else if (isListItem && body) {
          if (currentStmt.lastField === 'action') currentStmt.actions.push(unquote(body));
          else if (currentStmt.lastField === 'resource') currentStmt.resources.push(unquote(body));
        }
      }
    }

    // Environment Variables block
    if (kv && (key === 'Variables' || key === 'environment') && !val) {
      inEnvBlock = true;
      envIndent = ind;
      envScope = currentFn ? currentFn.name : 'Global';
      stack.push({ key, indent: ind });
      continue;
    }

    if (inEnvBlock && kv && ind > envIndent) {
      const itemFindings = [];
      if (SECRET_KEY_RE.test(key) && !isDynamicSecretValue(val)) {
        const f = {
          severity: 'error',
          category: 'Secrets',
          rule: 'plaintext-secret-env',
          line: lineNo,
          target: `${envScope}.${key}`,
          message: `Hardcoded secret-like environment variable "${key}" in ${envScope}; use Secrets Manager or SSM Parameter Store.`,
        };
        addFinding(findings, f);
        itemFindings.push(f);
      }
      envVars.push({
        line: lineNo,
        scope: envScope,
        name: key,
        value: val,
        risk: itemFindings.length ? 'review' : 'ok',
      });
      rows.push({
        index: rows.length + 1,
        line: lineNo,
        name: key,
        section: envScope,
        kind: 'env',
        target: envScope,
        detail: val || '(empty)',
        badge: 'ENV VAR',
        risk: itemFindings.length ? 'error' : 'ok',
        errorCount: itemFindings.length,
        warningCount: 0,
        raw: rawLine,
        findings: itemFindings,
        attrs: [
          { key: 'Scope', value: envScope },
          { key: 'Variable', value: key },
          { key: 'Value', value: val || '(empty)' },
        ],
      });
    }

    if (kv) stack.push({ key, indent: ind });
  }

  flushFn();
  flushStmt();

  return { meta, functions, routes, iam, envVars, rows };
}

function parseServerlessConfig(bufOrStr, fileName = 'template.yaml') {
  const text = Buffer.isBuffer(bufOrStr) ? bufOrStr.toString('utf8') : String(bufOrStr || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(text, fileName);
  const findings = [];

  const parsed = format === 'AWS SAM Config'
    ? parseSamConfigToml(text, lines, findings)
    : parseSamOrServerlessYaml(text, lines, format, findings);

  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: parsed.meta,
    totalLines: lines.length,
    functions: parsed.functions,
    routes: parsed.routes,
    iam: parsed.iam,
    envVars: parsed.envVars,
    rows: parsed.rows,
    findings,
    stats: {
      rowCount: parsed.rows.length,
      functionCount: parsed.functions.length,
      routeCount: parsed.routes.length,
      iamCount: parsed.iam.length,
      envCount: parsed.envVars.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function buildAuditMarkdown(entries) {
  const out = ['# AWS SAM & Serverless Security & IAM Audit', ''];
  let totalErrors = 0;
  let totalWarnings = 0;
  for (const e of entries) {
    totalErrors += e.parsed.stats.findingErrors;
    totalWarnings += e.parsed.stats.findingWarnings;
  }
  out.push(`- **Files scanned:** ${entries.length}`);
  out.push(`- **Errors:** ${totalErrors}`);
  out.push(`- **Warnings:** ${totalWarnings}`);
  out.push('');

  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName} (${p.meta.format})`);
    out.push(`- Functions: ${p.stats.functionCount} | Routes & Triggers: ${p.stats.routeCount} | IAM Statements: ${p.stats.iamCount} | Env Vars: ${p.stats.envCount}`);
    out.push('');
    if (p.findings.length) {
      out.push('| Severity | Category | Rule | Line | Target | Finding |');
      out.push('| --- | --- | --- | ---: | --- | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | ${f.category} | \`${f.rule}\` | ${f.line} | \`${f.target}\` | ${f.message} |`);
      }
    } else {
      out.push('_No security or IAM findings._');
    }
    out.push('');
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const out = [
    '# AWS SAM & Serverless Config Diff',
    '',
    `- **Baseline:** \`${leftName}\` (${left.meta.format})`,
    `- **Target:** \`${rightName}\` (${right.meta.format})`,
    '',
    '| Metric | Baseline | Target | Delta |',
    '| --- | ---: | ---: | ---: |',
    `| Lambda Functions | ${left.stats.functionCount} | ${right.stats.functionCount} | ${right.stats.functionCount - left.stats.functionCount} |`,
    `| Routes & Triggers | ${left.stats.routeCount} | ${right.stats.routeCount} | ${right.stats.routeCount - left.stats.routeCount} |`,
    `| IAM Statements | ${left.stats.iamCount} | ${right.stats.iamCount} | ${right.stats.iamCount - left.stats.iamCount} |`,
    `| Env Vars | ${left.stats.envCount} | ${right.stats.envCount} | ${right.stats.envCount - left.stats.envCount} |`,
    `| Errors | ${left.stats.findingErrors} | ${right.stats.findingErrors} | ${right.stats.findingErrors - left.stats.findingErrors} |`,
    `| Warnings | ${left.stats.findingWarnings} | ${right.stats.findingWarnings} | ${right.stats.findingWarnings - left.stats.findingWarnings} |`,
    '',
  ];

  const keyOf = (r) => `${r.kind}:${r.section}:${r.name}`;
  const lMap = new Map(left.rows.map((r) => [keyOf(r), r]));
  const rMap = new Map(right.rows.map((r) => [keyOf(r), r]));
  const added = [];
  const removed = [];
  const changed = [];

  for (const [k, rv] of rMap.entries()) {
    if (!lMap.has(k)) added.push(rv);
    else {
      const lv = lMap.get(k);
      if (lv.target !== rv.target || lv.detail !== rv.detail) changed.push({ left: lv, right: rv });
    }
  }
  for (const [k, lv] of lMap.entries()) {
    if (!rMap.has(k)) removed.push(lv);
  }

  out.push(`## Added (${added.length})`);
  for (const a of added) out.push(`- \`[${a.kind}]\` **${a.name}** (${a.section}) -> ${a.detail}`);
  out.push('');
  out.push(`## Removed (${removed.length})`);
  for (const r of removed) out.push(`- \`[${r.kind}]\` **${r.name}** (${r.section}) -> ${r.detail}`);
  out.push('');
  out.push(`## Changed (${changed.length})`);
  for (const c of changed) out.push(`- \`[${c.right.kind}]\` **${c.right.name}**: \`${c.left.detail}\` -> \`${c.right.detail}\``);
  out.push('');
  return out.join('\n');
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildMatrixCsv(parsed) {
  const lines = ['line,kind,section,name,target,detail,risk'];
  for (const r of parsed.rows) {
    lines.push([r.line, r.kind, r.section, r.name, r.target, r.detail, r.risk].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

function buildMatrixMarkdown(parsed, fileName) {
  const out = [
    `# AWS SAM & Serverless Matrix: ${fileName}`,
    '',
    `- **Format:** ${parsed.meta.format}`,
    `- **Lambda Functions:** ${parsed.stats.functionCount}`,
    `- **Routes & Triggers:** ${parsed.stats.routeCount}`,
    `- **IAM Statements:** ${parsed.stats.iamCount}`,
    `- **Env Vars:** ${parsed.stats.envCount}`,
    '',
    '| Line | Kind | Section | Entry | Target | Detail | Risk |',
    '| ---: | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of parsed.rows) {
    out.push(`| ${r.line} | ${r.kind} | \`${r.section}\` | \`${r.name}\` | \`${r.target}\` | ${r.detail} | ${r.risk} |`);
  }
  out.push('');
  return out.join('\n');
}

module.exports = {
  parseServerlessConfig,
  detectFormat,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildMatrixCsv,
  buildMatrixMarkdown,
};
