/* Internal bounded DER helpers for known key-container schemas.
 * Independent of the visual editor's UI model; not a general ASN.1 compiler.
 */
(function(scope){
  'use strict';
  const C=scope.WorkspaceCertificateConversion,MAX=65536;
  const check=(ok,m)=>{if(!ok)throw Error(m);};
  const cat=parts=>{const n=parts.reduce((n,a)=>n+a.length,0);check(n<=MAX,'单个密钥DER超过64 KiB。');const out=new Uint8Array(n);let p=0;for(const a of parts){out.set(a,p);p+=a.length;}return out;};
  function tlv(tag,value){let n=value.length,len=[];do{len.unshift(n%256);n=Math.floor(n/256);}while(n);return cat([Uint8Array.of(tag,...(value.length<128?[value.length]:[128+len.length,...len])),value]);}
  function oidValue(text){check(typeof text==='string'&&text.length<=1024&&/^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*))+$/u.test(text),'密钥算法OID格式错误。');const p=text.split('.').map(BigInt);check(p[0]<=2n&&(p[0]===2n||p[1]<40n),'OID首两项无效。');const out=[];for(let n of [p[0]*40n+p[1],...p.slice(2)]){check(n<(1n<<128n),'OID分量过大。');const a=[Number(n&127n)];while((n>>=7n)>0n)a.unshift(Number(n&127n)|128);out.push(...a);}return Uint8Array.from(out);}
  function oidText(a){return C.oidValue({tag:6,value:a,compatibility:[]});}
  function integer(value){check((typeof value==='string'||Number.isSafeInteger(value))&&String(value).length<=4096&&/^-?(?:0|[1-9]\d*|0x[0-9a-f]+)$/i.test(String(value)),'密钥整数无效。');let n=/^-0x/i.test(String(value))?-BigInt(String(value).slice(1)):BigInt(value),width=1;while(n<-(1n<<BigInt(width*8-1))||n>=(1n<<BigInt(width*8-1)))width++;if(n<0)n+=1n<<BigInt(width*8);return C.unhex(n.toString(16).padStart(width*2,'0'));}
  function build(root){let count=0;const ancestors=new Set();function emit(n,depth){check(depth<=32&&++count<=4096&&n&&typeof n==='object'&&!Array.isArray(n)&&!ancestors.has(n),'密钥DER节点无效或超限。');ancestors.add(n);try{const t=String(n.type||'').toUpperCase();let value;
      if(t==='SEQUENCE'){check(Array.isArray(n.children),'SEQUENCE缺少children。');return tlv(48,cat(n.children.map(x=>emit(x,depth+1))));}
      if(t==='INTEGER')return tlv(2,integer(n.value));
      if(t==='OID')return tlv(6,oidValue(n.value));
      if(t==='NULL')return tlv(5,new Uint8Array());
      if(t==='RAW'){value=C.unhex(n.value);check(value.length<=MAX,'RAW密钥对象过大。');C.parse(value);return value;}
      if(t==='OCTET STRING'||t==='BIT STRING'){check(!(n.child&&n.value),'不同时接受字节与子结构。');value=n.child?emit(n.child,depth+1):C.unhex(n.value||'');if(t==='BIT STRING'){const u=n.unused??0;check(Number.isInteger(u)&&u>=0&&u<=7&&(value.length||u===0)&&(!u||!(value.at(-1)&((1<<u)-1)))&&(!n.child||u===0),'BIT STRING未使用位错误。');return tlv(3,cat([Uint8Array.of(u),value]));}return tlv(4,value);}
      if(t==='CONTEXT'){check(Number.isInteger(n.tag)&&n.tag>=0&&n.tag<=30&&(n.explicit==null||typeof n.explicit==='boolean'),'密钥上下文标签参数错误。');const inner=emit(n.child,depth+1);if(n.explicit!==false)return tlv(160+n.tag,inner);const r=C.parse(inner);return tlv(128+(r.tag&32)+n.tag,r.value);}
      throw Error('密钥编码器不支持该类型：'+t);
    }finally{ancestors.delete(n);}}const result=emit(root,0);C.parse(result);return result;}
  function fromDer(data){check(data instanceof Uint8Array&&data.length<=MAX,'密钥DER过大。');const root=C.materialParse(data);function node(n){if(n.tag===48)return {type:'SEQUENCE',children:n.children.map(node)};if(n.tag===6)return {type:'OID',value:oidText(n.value)};if(n.tag===2){let value=BigInt('0x'+C.hex(n.value));if(n.value[0]&128)value-=1n<<BigInt(n.value.length*8);return {type:'INTEGER',value:value.toString()};}if(n.tag===5)return {type:'NULL'};if(n.tag===4)return {type:'OCTET STRING',value:C.hex(n.value)};if(n.tag===3)return {type:'BIT STRING',unused:n.value[0],value:C.hex(n.value.subarray(1))};return {type:'RAW',value:C.hex(n.raw)};}return node(root);}
  scope.WorkspaceKeyDer=Object.freeze({build,fromDer,MAX});
})(globalThis);
