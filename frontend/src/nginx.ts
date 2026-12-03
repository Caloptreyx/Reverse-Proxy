// Mirrors `src/rules/nginx.rs` so users get instant client-side feedback before submitting.

export const MAX_NGINX_CONFIG_LENGTH = 4096;

export const ALLOWED_NGINX_DIRECTIVES: ReadonlySet<string> = new Set([
  'add_header',
  'add_trailer',
  'allow',
  'break',
  'charset',
  'chunked_transfer_encoding',
  'client_body_buffer_size',
  'client_body_timeout',
  'client_header_buffer_size',
  'client_header_timeout',
  'client_max_body_size',
  'default_type',
  'deny',
  'etag',
  'expires',
  'gzip',
  'gzip_comp_level',
  'gzip_disable',
  'gzip_min_length',
  'gzip_proxied',
  'gzip_types',
  'gzip_vary',
  'if',
  'if_modified_since',
  'ignore_invalid_headers',
  'keepalive_requests',
  'keepalive_timeout',
  'large_client_header_buffers',
  'location',
  'more_clear_headers',
  'more_clear_input_headers',
  'more_set_headers',
  'more_set_input_headers',
  'proxy_buffer_size',
  'proxy_buffering',
  'proxy_buffers',
  'proxy_busy_buffers_size',
  'proxy_connect_timeout',
  'proxy_cookie_domain',
  'proxy_cookie_flags',
  'proxy_cookie_path',
  'proxy_hide_header',
  'proxy_http_version',
  'proxy_ignore_headers',
  'proxy_intercept_errors',
  'proxy_max_temp_file_size',
  'proxy_method',
  'proxy_next_upstream',
  'proxy_next_upstream_timeout',
  'proxy_next_upstream_tries',
  'proxy_pass_header',
  'proxy_pass_request_body',
  'proxy_pass_request_headers',
  'proxy_read_timeout',
  'proxy_redirect',
  'proxy_request_buffering',
  'proxy_send_timeout',
  'proxy_set_body',
  'proxy_set_header',
  'proxy_ssl_name',
  'proxy_ssl_server_name',
  'real_ip_header',
  'real_ip_recursive',
  'return',
  'rewrite',
  'satisfy',
  'send_timeout',
  'server_tokens',
  'set_real_ip_from',
  'sub_filter',
  'sub_filter_last_modified',
  'sub_filter_once',
  'sub_filter_types',
  'underscores_in_headers',
]);

export interface NginxPreset {
  id: 'large_uploads' | 'long_timeouts' | 'disable_buffering' | 'cors' | 'real_ip';
  snippet: string;
}

export const NGINX_PRESETS: readonly NginxPreset[] = [
  {
    id: 'large_uploads',
    snippet: 'client_max_body_size 100m;',
  },
  {
    id: 'long_timeouts',
    snippet: 'proxy_read_timeout 300s;\nproxy_send_timeout 300s;',
  },
  {
    id: 'disable_buffering',
    snippet: 'proxy_buffering off;\nproxy_request_buffering off;',
  },
  {
    id: 'cors',
    snippet: 'add_header Access-Control-Allow-Origin * always;',
  },
  {
    id: 'real_ip',
    snippet: 'proxy_set_header X-Real-IP $remote_addr;\nproxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
  },
];

export const COMMON_ALLOWED_DIRECTIVES = [
  'client_max_body_size',
  'proxy_read_timeout',
  'proxy_send_timeout',
  'proxy_buffering',
  'proxy_request_buffering',
  'proxy_set_header',
  'add_header',
  'gzip',
  'allow',
  'deny',
  'rewrite',
  'return',
  'location',
  'if',
] as const;

const unescapeToken = (raw: string): string => {
  let out = '';
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    const next = raw[++i];
    if (next === undefined) {
      out += '\\';
    } else if (next === '"' || next === "'" || next === '\\') {
      out += next;
    } else if (next === 't') {
      out += '\t';
    } else if (next === 'r') {
      out += '\r';
    } else if (next === 'n') {
      out += '\n';
    } else {
      out += `\\${next}`;
    }
  }
  return out;
};

/**
 * Validates a custom nginx snippet client-side using the same rules as `src/rules/nginx.rs`.
 * Returns `null` when valid (or empty), or a human-readable error message.
 */
export function validateNginxSnippet(input: string): string | null {
  const config = input.replace(/\r\n/g, '\n').trim();
  if (!config) return null;

  if (config.length > MAX_NGINX_CONFIG_LENGTH) {
    return `The custom nginx configuration may not be longer than ${MAX_NGINX_CONFIG_LENGTH} characters.`;
  }

  if (config.includes('# calagopus-reverse-proxy:')) {
    return 'The custom nginx configuration may not contain the ownership marker.';
  }

  const names: string[] = [];
  let statementStarted = false;
  let depth = 0;
  let i = 0;

  while (i < config.length) {
    const c = config[i];
    i++;

    if (c === ' ' || c === '\t' || c === '\r' || c === '\n') {
      continue;
    }

    if (c === '#') {
      while (i < config.length && config[i] !== '\n') {
        i++;
      }
      if (i < config.length) i++;
      continue;
    }

    if (c === ';' || c === '{') {
      if (!statementStarted) {
        return `Unexpected \`${c}\` in the custom nginx configuration.`;
      }
      statementStarted = false;
      if (c === '{') depth++;
      continue;
    }

    if (c === '}') {
      if (statementStarted) {
        return 'Unexpected `}` in the custom nginx configuration.';
      }
      if (depth === 0) {
        return 'The custom nginx configuration has an unmatched `}`.';
      }
      depth--;
      continue;
    }

    let raw = '';
    if (c === '"' || c === "'") {
      const quote = c;
      let closed = false;
      while (i < config.length) {
        const next = config[i];
        i++;
        if (next === '\\') {
          if (i >= config.length) {
            return 'The custom nginx configuration has an unclosed quote.';
          }
          raw += `\\${config[i]}`;
          i++;
        } else if (next === quote) {
          closed = true;
          break;
        } else {
          raw += next;
        }
      }
      if (!closed) {
        return 'The custom nginx configuration has an unclosed quote.';
      }
      const peek = config[i];
      if (
        peek !== undefined &&
        peek !== ' ' &&
        peek !== '\t' &&
        peek !== '\r' &&
        peek !== '\n' &&
        peek !== ';' &&
        peek !== '{'
      ) {
        if (peek === ')') {
          i++;
        } else {
          return `Unexpected \`${peek}\` after a quote in the custom nginx configuration.`;
        }
      }
    } else {
      let cur = c;
      let variable = false;
      while (true) {
        if (cur === '{' && variable) {
          variable = false;
          raw += cur;
        } else if (cur === '\\') {
          variable = false;
          if (i >= config.length) {
            return 'The custom nginx configuration may not end with a `\\`.';
          }
          raw += `\\${config[i]}`;
          i++;
        } else {
          variable = cur === '$';
          raw += cur;
        }

        const peek = config[i];
        if (
          peek === undefined ||
          peek === ' ' ||
          peek === '\t' ||
          peek === '\r' ||
          peek === '\n' ||
          peek === ';' ||
          (peek === '{' && !variable)
        ) {
          break;
        }
        cur = peek;
        i++;
      }
    }

    const token = unescapeToken(raw);
    if (token.includes('(?')) {
      return 'PCRE extensions such as named capture groups (`(?...`) are not allowed in the custom nginx configuration.';
    }
    if (!statementStarted) {
      names.push(token);
      statementStarted = true;
    }
  }

  if (statementStarted) {
    return 'The custom nginx configuration has a statement without a closing `;`.';
  }
  if (depth !== 0) {
    return 'The custom nginx configuration has an unclosed `{`.';
  }

  for (const name of names) {
    if (!ALLOWED_NGINX_DIRECTIVES.has(name)) {
      return `The \`${name}\` directive is not allowed in the custom nginx configuration.`;
    }
  }

  return null;
}
