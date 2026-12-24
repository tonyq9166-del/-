// Build-time checks for direct literal importScripts calls and CSS url/@import.
// No application code is executed. This is not a JS/CSS conformance parser or
// a proof of computed fetch/module/Worker URLs, aliases, or external resources.
const origin = new URL('https://offline-crypto-tool.local/');
const fail = message => { throw new Error(message); };

function jsTokens(source) {
  const result = [], controls = [], regexAfter = new Set(['(', '[', '{', '=', ':', ',', ';', '!', '?', '&', '|', '+', '-', '*', '%', '^', '~', '<', '>', 'return', 'throw', 'case', 'delete', 'void', 'typeof', 'yield', 'await', 'else', 'do']);
  let i = 0, canRegex = true;
  while (i < source.length) {
    if (/\s/.test(source[i])) { i++; continue; }
    if (source.startsWith('//', i)) { i = source.indexOf('\n', i + 2); if (i < 0) break; continue; }
    if (source.startsWith('/*', i)) { const end = source.indexOf('*/', i + 2); if (end < 0) fail('Unclosed JS comment in resource source.'); i = end + 2; continue; }
    const start = i, c = source[i];
    if (c === '"' || c === "'" || c === '`') {
      let value = '', dynamic = false, closed = false; i++;
      while (i < source.length) {
        let c = source[i++];
        if (c === source[start]) { closed = true; break; }
        if (source[start] === '`' && c === '$' && source[i] === '{') dynamic = true;
        if (c !== '\\') { value += c; continue; }
        if (i >= source.length) break;
        c = source[i++];
        if (c === '\n') continue;
        if (c === '\r') { if (source[i] === '\n') i++; continue; }
        const escapes = {n:'\n', r:'\r', t:'\t', b:'\b', f:'\f', v:'\v', '0':'\0'};
        if (Object.hasOwn(escapes,c)) value += escapes[c];
        else if (c === 'x' || c === 'u') {
          let digits;
          if (c === 'u' && source[i] === '{') { const end=source.indexOf('}',++i); if(end<0)fail('Invalid JS URL escape.');digits=source.slice(i,end);i=end+1; }
          else { const n=c==='x'?2:4;digits=source.slice(i,i+n);i+=n; }
          if (!/^[0-9a-f]+$/i.test(digits) || parseInt(digits,16)>0x10ffff) fail('Invalid JS URL escape.');
          value += String.fromCodePoint(parseInt(digits,16));
        } else value += c;
      }
      if (!closed) fail('Unclosed JS string in resource source.');
      result.push({type:dynamic?'dynamic':'string', value, start}); canRegex=false; continue;
    }
    // Skip regex literals rather than interpreting loader-like text inside one.
    if (c === '/' && canRegex) {
      let cls=false, closed=false; i++;
      while(i<source.length){const x=source[i++];if(x==='\\'){i++;continue;}if(x==='[')cls=true;else if(x===']')cls=false;else if(x==='/'&&!cls){closed=true;break;}else if(x==='\n')break;}
      if(!closed)fail('Unrecognized regex in resource source.');
      while(/[a-z]/i.test(source[i]||''))i++;
      result.push({type:'regex',value:'/',start});canRegex=false;continue;
    }
    const word=/^[\w$]+/.exec(source.slice(i));
    if(word){i+=word[0].length;result.push({type:'word',value:word[0],start});canRegex=regexAfter.has(word[0]);continue;}
    const prev=result.at(-1)?.value;
    result.push({type:'punct',value:c,start});i++;
    if(c==='(')controls.push(['if','while','for','with','switch','catch'].includes(prev));
    canRegex=c===')'?!!controls.pop():c==='}'||regexAfter.has(c);
  }
  return result;
}

export function workerImports(source) {
  if (!/\bimportScripts\s*\(/.test(source)) return [];
  const tokens=jsTokens(source), urls=[];
  for(let i=0;i<tokens.length;i++){
    if(tokens[i].type!=='word'||tokens[i].value!=='importScripts'||tokens[i+1]?.value!=='(')continue;
    const prev=tokens[i-1]?.value;
    if(prev==='function'||prev==='new')continue;
    if(prev==='.'&&!['self','globalThis'].includes(tokens[i-2]?.value))continue;
    let j=i+2;
    if(tokens[j]?.value===')'){i=j;continue;}
    for(;;){
      if(tokens[j]?.type!=='string')fail(`Computed importScripts at offset ${tokens[i].start}; declare literal URLs for build validation.`);
      urls.push(tokens[j++].value);
      if(tokens[j]?.value===')')break;
      if(tokens[j++]?.value!==',')fail(`Nonliteral importScripts expression at offset ${tokens[i].start}.`);
      if(tokens[j]?.value===')')break;
    }
    i=j;
  }
  return urls;
}

function cssUnescape(value) {
  return value.replace(/\\(?:([0-9a-f]{1,6})[\t\n\r\f ]?|\r\n|[\n\r\f]|([^\n\r\f]))/gi, (_m,hex,c)=>{
    if(!hex)return c||'';
    const n=parseInt(hex,16);return String.fromCodePoint(n===0||n>0x10ffff||(n>=0xd800&&n<=0xdfff)?0xfffd:n);
  });
}
export function cssResources(source) {
  let i=0;const urls=[];
  function skip(){for(;;){while(/\s/.test(source[i]||''))i++;if(!source.startsWith('/*',i))return;const end=source.indexOf('*/',i+2);if(end<0)fail('Unclosed CSS comment.');i=end+2;}}
  function quoted(){const quote=source[i++];let value='';while(i<source.length){const c=source[i++];if(c===quote)return cssUnescape(value);if(c==='\\'&&i<source.length){value+=c+source[i++];}else value+=c;}fail('Unclosed CSS URL string.');}
  while(i<source.length){
    skip();if(i>=source.length)break;
    if(source[i]==='"'||source[i]==="'"){quoted();continue;}
    const m=/^(@import\b|url\s*\()/i.exec(source.slice(i));
    if(!m){i++;continue;}
    // Do not read my-url(...) or custom identifier suffixes as url(...).
    if(i&&/[\w-]/.test(source[i-1])){i++;continue;}
    i+=m[0].length;skip();
    if(m[0][0]==='@'){
      if(source[i]==='"'||source[i]==="'")urls.push(quoted());
      continue; // url(...) form is processed on the next iteration.
    }
    let value='';
    if(source[i]==='"'||source[i]==="'"){value=quoted();skip();if(source[i++]!==')')fail('Invalid CSS url() terminator.');}
    else {let closed=false;while(i<source.length){const c=source[i++];if(c==='\\'&&i<source.length){value+=c+source[i++];continue;}if(c===')'){closed=true;break;}value+=c;}if(!closed)fail('Unclosed CSS url().');value=cssUnescape(value.trim());}
    if(value)urls.push(value);
  }
  return urls;
}

export async function validateNestedResources({names, scripts=new Map(), styles=[], readText}) {
  const edges=[], visited=new Set();
  const local=(raw,base,from)=>{
    const url=new URL(raw,base);
    if(url.origin!==origin.origin)return null; // no external fetch/policy
    let pathname;try{pathname=decodeURIComponent(url.pathname).slice(1);}catch{fail(`Invalid resource URL in ${from}: ${raw}`);}
    if(!names.has(pathname))fail(`Missing local nested resource: ${from} -> ${raw} (resolved ${pathname})`);
    return {url,pathname};
  };
  async function visitWorker(name,workerBase){
    const key=`worker:${workerBase.href}:${name}`;if(visited.has(key))return;visited.add(key);
    for(const raw of workerImports(await readText(name))){
      const target=local(raw,workerBase,name);if(!target)continue;
      const expected=scripts.get(target.pathname);
      if(expected!==undefined&&target.url.search!==expected)fail(`Shared script revision mismatch: ${name} -> ${raw}; entry requires ${target.pathname}${expected}`);
      edges.push({kind:'importScripts',from:name,to:target.pathname,query:target.url.search,worker:workerBase.pathname.slice(1)});
      // importScripts inside an imported script resolves against the original
      // worker location, NOT against that imported script's directory.
      await visitWorker(target.pathname,workerBase);
    }
  }
  async function visitCss(name){
    const key=`css:${name}`;if(visited.has(key))return;visited.add(key);
    for(const raw of cssResources(await readText(name))){
      if(raw.startsWith('#'))continue;
      const target=local(raw,new URL(name,origin),name);if(!target)continue;
      edges.push({kind:'css',from:name,to:target.pathname,query:target.url.search});
      if(target.pathname.toLowerCase().endsWith('.css'))await visitCss(target.pathname);
    }
  }
  for(const name of [...names].filter(n=>n.startsWith('workers/')&&n.endsWith('.js')).sort())await visitWorker(name,new URL(name,origin));
  for(const name of [...new Set(styles)].sort())await visitCss(name);
  return edges;
}
