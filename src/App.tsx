/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useMemo, useState } from 'react';
import CryptoJS from 'crypto-js';
import forge from 'node-forge';
import {
  AlertTriangle,
  ArrowRight,
  ArrowRightLeft,
  Check,
  ChevronDown,
  Copy,
  Eye,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Unlock,
} from 'lucide-react';

const extractBase64Key = (pem: string) =>
  pem
    .replace(/-----BEGIN [^-]+-----/g, '')
    .replace(/-----END [^-]+-----/g, '')
    .replace(/\s+/g, '');

const formatAsPem = (base64Key: string, type: 'PUBLIC KEY' | 'RSA PRIVATE KEY') => {
  if (base64Key.includes('-----BEGIN')) return base64Key;
  const cleanKey = base64Key.replace(/\s+/g, '');
  const chunks = cleanKey.match(/.{1,64}/g) || [];
  return `-----BEGIN ${type}-----\n${chunks.join('\n')}\n-----END ${type}-----`;
};

type CryptoType = 'symmetric' | 'asymmetric';
type SymmetricMode = 'encrypt' | 'decrypt';
type RsaMode = 'generate' | 'encrypt' | 'decrypt';
type CopyTarget = 'result' | 'public' | 'private' | null;

const symmetricAlgorithms = [
  {
    value: 'AES',
    label: 'AES',
    note: '推荐',
    description: '适合日常使用，优先选择这一项。',
  },
  {
    value: 'TripleDES',
    label: 'Triple DES',
    note: '兼容',
    description: '用于兼容旧内容，不建议作为新方案。',
  },
  {
    value: 'Rabbit',
    label: 'Rabbit',
    note: '流加密',
    description: '轻量的流加密算法，适合兼容已有内容。',
  },
  {
    value: 'RC4',
    label: 'RC4',
    note: '旧式',
    description: '仅用于读取旧内容，不建议继续使用。',
  },
];

export default function App() {
  const [cryptoType, setCryptoType] = useState<CryptoType>('symmetric');
  const [mode, setMode] = useState<SymmetricMode>('encrypt');
  const [algorithm, setAlgorithm] = useState('AES');
  const [secretKey, setSecretKey] = useState('');
  const [showSecretKey, setShowSecretKey] = useState(false);
  const [inputText, setInputText] = useState('');
  const [outputText, setOutputText] = useState('');
  const [rsaMode, setRsaMode] = useState<RsaMode>('generate');
  const [myPublicKey, setMyPublicKey] = useState('');
  const [myPrivateKey, setMyPrivateKey] = useState('');
  const [isGenerating, setIsGenerating] = useState(false);
  const [rsaInputText, setRsaInputText] = useState('');
  const [rsaTargetKey, setRsaTargetKey] = useState('');
  const [rsaOutputText, setRsaOutputText] = useState('');
  const [teamCode, setTeamCode] = useState('');
  const [copiedTarget, setCopiedTarget] = useState<CopyTarget>(null);
  const [error, setError] = useState('');

  const teamTag = useMemo(
    () =>
      teamCode
        ? `Team-${CryptoJS.SHA256(teamCode).toString().slice(0, 6).toUpperCase()}`
        : '',
    [teamCode],
  );

  const selectedAlgorithm =
    symmetricAlgorithms.find((item) => item.value === algorithm) ?? symmetricAlgorithms[0];
  const isEncrypting =
    (cryptoType === 'symmetric' && mode === 'encrypt') ||
    (cryptoType === 'asymmetric' && rsaMode === 'encrypt');
  const activeInput = cryptoType === 'symmetric' ? inputText : rsaInputText;
  const activeOutput = cryptoType === 'symmetric' ? outputText : rsaOutputText;

  useEffect(() => {
    if (cryptoType === 'symmetric') processSymmetric();
  }, [inputText, secretKey, mode, algorithm, cryptoType, teamCode]);

  useEffect(() => {
    if (cryptoType === 'asymmetric' && rsaMode !== 'generate') processAsymmetric();
  }, [rsaInputText, rsaTargetKey, rsaMode, cryptoType, teamCode]);

  const processSymmetric = () => {
    setError('');
    if (!inputText) {
      setOutputText('');
      return;
    }
    if (!secretKey) {
      setOutputText('');
      setError('请先填写共享密钥');
      return;
    }

    const cleanInput = inputText.replace(/^\s*\[Team-[A-Z0-9]{6}\]\s*/i, '').trim();
    const prefix = teamTag ? `[${teamTag}]\n` : '';

    try {
      if (mode === 'encrypt') {
        let encrypted = '';
        switch (algorithm) {
          case 'AES':
            encrypted = CryptoJS.AES.encrypt(cleanInput, secretKey).toString();
            break;
          case 'TripleDES':
            encrypted = CryptoJS.TripleDES.encrypt(cleanInput, secretKey).toString();
            break;
          case 'Rabbit':
            encrypted = CryptoJS.Rabbit.encrypt(cleanInput, secretKey).toString();
            break;
          case 'RC4':
            encrypted = CryptoJS.RC4.encrypt(cleanInput, secretKey).toString();
            break;
        }
        setOutputText(prefix + encrypted);
      } else {
        let bytes;
        switch (algorithm) {
          case 'AES':
            bytes = CryptoJS.AES.decrypt(cleanInput, secretKey);
            break;
          case 'TripleDES':
            bytes = CryptoJS.TripleDES.decrypt(cleanInput, secretKey);
            break;
          case 'Rabbit':
            bytes = CryptoJS.Rabbit.decrypt(cleanInput, secretKey);
            break;
          case 'RC4':
            bytes = CryptoJS.RC4.decrypt(cleanInput, secretKey);
            break;
        }
        const decrypted = bytes?.toString(CryptoJS.enc.Utf8) || '';
        if (!decrypted) throw new Error('Decryption failed');
        setOutputText(decrypted);
      }
    } catch {
      setOutputText('');
      setError('无法解密，请检查密钥、算法或密文是否正确');
    }
  };

  const generateRSAKeys = () => {
    setIsGenerating(true);
    setError('');
    window.setTimeout(() => {
      try {
        const keypair = forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });
        setMyPublicKey(extractBase64Key(forge.pki.publicKeyToPem(keypair.publicKey)));
        setMyPrivateKey(extractBase64Key(forge.pki.privateKeyToPem(keypair.privateKey)));
      } catch {
        setError('密钥生成失败，请稍后重试');
      } finally {
        setIsGenerating(false);
      }
    }, 50);
  };

  const processAsymmetric = () => {
    setError('');
    if (!rsaInputText) {
      setRsaOutputText('');
      return;
    }
    if (!rsaTargetKey) {
      setRsaOutputText('');
      setError(rsaMode === 'encrypt' ? '请先粘贴接收方公钥' : '请先粘贴你的私钥');
      return;
    }

    const cleanInput = rsaInputText.replace(/^\s*\[Team-[A-Z0-9]{6}\]\s*/i, '').trim();
    const prefix = teamTag ? `[${teamTag}]\n` : '';

    try {
      if (rsaMode === 'encrypt') {
        const publicKey = forge.pki.publicKeyFromPem(formatAsPem(rsaTargetKey, 'PUBLIC KEY'));
        const encrypted = publicKey.encrypt(forge.util.encodeUtf8(cleanInput), 'RSA-OAEP');
        setRsaOutputText(prefix + forge.util.encode64(encrypted));
      } else {
        const privateKey = forge.pki.privateKeyFromPem(
          formatAsPem(rsaTargetKey, 'RSA PRIVATE KEY'),
        );
        const decrypted = privateKey.decrypt(forge.util.decode64(cleanInput), 'RSA-OAEP');
        setRsaOutputText(forge.util.decodeUtf8(decrypted));
      }
    } catch {
      setRsaOutputText('');
      setError(rsaMode === 'encrypt' ? '公钥格式不正确，无法加密' : '私钥不匹配或密文已损坏');
    }
  };

  const handleCopy = async (text: string, target: CopyTarget) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedTarget(target);
      window.setTimeout(() => setCopiedTarget(null), 1800);
    } catch {
      setError('复制失败，请手动选中内容复制');
    }
  };

  const switchCryptoType = (type: CryptoType) => {
    setCryptoType(type);
    setError('');
  };

  const switchSymmetricMode = (nextMode: SymmetricMode) => {
    setMode(nextMode);
    setError('');
  };

  const switchRsaMode = (nextMode: RsaMode) => {
    setRsaMode(nextMode);
    setError('');
    setRsaInputText('');
    setRsaOutputText('');
    setRsaTargetKey(nextMode === 'decrypt' ? myPrivateKey : '');
  };

  const transferSymmetricResult = () => {
    if (!outputText) return;
    setMode(mode === 'encrypt' ? 'decrypt' : 'encrypt');
    setInputText(outputText);
  };

  const clearActiveInput = () =>
    cryptoType === 'symmetric' ? setInputText('') : setRsaInputText('');

  const isKeyGenerationView = cryptoType === 'asymmetric' && rsaMode === 'generate';

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand" aria-label="小羊密信">
            <div className="brand-mark" aria-hidden="true">
              <Lock size={15} strokeWidth={2.2} />
            </div>
            <div className="brand-copy">
              <strong>小羊密信</strong>
              <span>本地加密工具</span>
            </div>
          </div>

          <nav className="type-switch" aria-label="选择加密方式">
            <button
              type="button"
              aria-pressed={cryptoType === 'symmetric'}
              className={cryptoType === 'symmetric' ? 'active' : ''}
              onClick={() => switchCryptoType('symmetric')}
            >
              <KeyRound size={14} />
              共享密钥
            </button>
            <button
              type="button"
              aria-pressed={cryptoType === 'asymmetric'}
              className={cryptoType === 'asymmetric' ? 'active' : ''}
              onClick={() => switchCryptoType('asymmetric')}
            >
              <Fingerprint size={14} />
              公私钥
            </button>
          </nav>

          <div className="local-status">
            <ShieldCheck size={15} />
            <span>仅在本机处理</span>
          </div>
        </div>
      </header>

      <main className="page-wrap">
        <section className="page-heading">
          <div className="heading-copy">
            <span className="page-kicker">
              {cryptoType === 'symmetric' ? '共享密钥模式' : 'RSA 公私钥模式'}
            </span>
            <h1>{cryptoType === 'symmetric' ? '共享密钥加密' : '公私钥加密'}</h1>
            <p>
              {cryptoType === 'symmetric'
                ? '适合已经安全约定同一密钥的双方，输入内容后会自动处理。'
                : '用公钥加密、私钥解密，适合不便提前共享密码的场景。'}
            </p>
          </div>

          <div className="privacy-note">
            <div className="privacy-icon" aria-hidden="true">
              <ShieldCheck size={18} />
            </div>
            <div>
              <strong>所有运算都在浏览器中完成</strong>
              <span>明文、密钥和结果不会上传</span>
            </div>
          </div>
        </section>

        <section className="workspace">
          <aside className="settings-panel">
            <div className="panel-head">
              <div>
                <span className="panel-label">配置</span>
                <h2>{cryptoType === 'symmetric' ? '加密设置' : 'RSA 设置'}</h2>
              </div>
              {!isKeyGenerationView && (
                <span className="live-status">
                  <i />
                  实时生效
                </span>
              )}
            </div>

            {cryptoType === 'symmetric' ? (
              <div className="settings-body">
                <div className="field">
                  <div className="field-label-row">
                    <label>操作</label>
                    <span>选择处理方向</span>
                  </div>
                  <div className="seg two">
                    <button
                      type="button"
                      aria-pressed={mode === 'encrypt'}
                      className={mode === 'encrypt' ? 'active' : ''}
                      onClick={() => switchSymmetricMode('encrypt')}
                    >
                      <Lock size={14} />
                      加密
                    </button>
                    <button
                      type="button"
                      aria-pressed={mode === 'decrypt'}
                      className={mode === 'decrypt' ? 'active' : ''}
                      onClick={() => switchSymmetricMode('decrypt')}
                    >
                      <Unlock size={14} />
                      解密
                    </button>
                  </div>
                </div>

                <div className="field">
                  <div className="field-label-row">
                    <label htmlFor="algorithm">算法</label>
                    <span>{selectedAlgorithm.note}</span>
                  </div>
                  <div className="select-wrap">
                    <select
                      id="algorithm"
                      value={algorithm}
                      onChange={(event) => setAlgorithm(event.target.value)}
                    >
                      {symmetricAlgorithms.map((item) => (
                        <option key={item.value} value={item.value}>
                          {item.label}
                        </option>
                      ))}
                    </select>
                    <ChevronDown size={15} aria-hidden="true" />
                  </div>
                  <p className="hint">{selectedAlgorithm.description}</p>
                </div>

                <div className="field">
                  <label htmlFor="secret-key">共享密钥</label>
                  <div className="input-with-action">
                    <input
                      id="secret-key"
                      type={showSecretKey ? 'text' : 'password'}
                      value={secretKey}
                      onChange={(event) => setSecretKey(event.target.value)}
                      placeholder="输入双方约定的密钥"
                      autoComplete="off"
                    />
                    <button
                      type="button"
                      onClick={() => setShowSecretKey((current) => !current)}
                      aria-label={showSecretKey ? '隐藏共享密钥' : '显示共享密钥'}
                      title={showSecretKey ? '隐藏密钥' : '显示密钥'}
                    >
                      {showSecretKey ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>
                  <p className="hint">密钥和密文建议通过不同渠道发送。</p>
                </div>
              </div>
            ) : (
              <div className="settings-body">
                <div className="field">
                  <div className="field-label-row">
                    <label>操作</label>
                    <span>选择当前任务</span>
                  </div>
                  <div className="seg three">
                    <button
                      type="button"
                      aria-pressed={rsaMode === 'generate'}
                      className={rsaMode === 'generate' ? 'active' : ''}
                      onClick={() => switchRsaMode('generate')}
                    >
                      生成
                    </button>
                    <button
                      type="button"
                      aria-pressed={rsaMode === 'encrypt'}
                      className={rsaMode === 'encrypt' ? 'active' : ''}
                      onClick={() => switchRsaMode('encrypt')}
                    >
                      加密
                    </button>
                    <button
                      type="button"
                      aria-pressed={rsaMode === 'decrypt'}
                      className={rsaMode === 'decrypt' ? 'active' : ''}
                      onClick={() => switchRsaMode('decrypt')}
                    >
                      解密
                    </button>
                  </div>
                </div>

                {rsaMode === 'generate' ? (
                  <div className="key-intro">
                    <div className="key-intro-title">
                      <div className="key-intro-icon" aria-hidden="true">
                        <KeyRound size={18} />
                      </div>
                      <div>
                        <h3>创建一组新密钥</h3>
                        <p>公钥可以分享，私钥只留给自己。</p>
                      </div>
                    </div>
                    <button
                      type="button"
                      className="primary-btn"
                      onClick={generateRSAKeys}
                      disabled={isGenerating}
                    >
                      {isGenerating ? (
                        <RefreshCw className="spin" size={16} />
                      ) : (
                        <KeyRound size={16} />
                      )}
                      {isGenerating
                        ? '正在生成…'
                        : myPublicKey
                          ? '重新生成密钥'
                          : '生成密钥对'}
                    </button>
                    <p className="hint">生成 1024 位演示密钥，适合短文本使用。</p>
                  </div>
                ) : (
                  <div className="field">
                    <label htmlFor="rsa-key">
                      {rsaMode === 'encrypt' ? '接收方公钥' : '你的私钥'}
                    </label>
                    <textarea
                      id="rsa-key"
                      className="mono-area"
                      value={rsaTargetKey}
                      onChange={(event) => setRsaTargetKey(event.target.value)}
                      placeholder={rsaMode === 'encrypt' ? '粘贴对方发来的公钥' : '粘贴你的私钥'}
                      spellCheck={false}
                    />
                    <p className="hint">
                      {rsaMode === 'encrypt'
                        ? '公钥只能用于加密，不能解开消息。'
                        : '私钥用于解密，请勿发送给任何人。'}
                    </p>
                  </div>
                )}
              </div>
            )}

            <div className="team-card">
              <div className="team-head">
                <div>
                  <strong>团队标识</strong>
                  <span>可选</span>
                </div>
                {teamTag && <code>[{teamTag}]</code>}
              </div>
              <p>给密文加一个可辨认的前缀，不会增强加密强度。</p>
              <input
                value={teamCode}
                onChange={(event) => setTeamCode(event.target.value)}
                placeholder="输入团队暗号"
                aria-label="团队暗号"
                autoComplete="off"
              />
            </div>
          </aside>

          <section className="work-panel">
            <div className="panel-head work-head">
              <div>
                <span className="panel-label">{isKeyGenerationView ? '密钥' : '内容'}</span>
                <h2>{isKeyGenerationView ? '保存密钥' : '输入与结果'}</h2>
              </div>
              <div className="work-actions">
                {!isKeyGenerationView && <span className="auto-note">输入后自动处理</span>}
                {cryptoType === 'symmetric' && outputText && (
                  <button type="button" className="ghost-btn" onClick={transferSymmetricResult}>
                    <ArrowRightLeft size={14} />
                    反向处理
                  </button>
                )}
              </div>
            </div>

            {isKeyGenerationView ? (
              <KeyPairView
                publicKey={myPublicKey}
                privateKey={myPrivateKey}
                copiedTarget={copiedTarget}
                onCopy={handleCopy}
              />
            ) : (
              <div className="editor-grid">
                <section className="editor-card input-card">
                  <div className="editor-head">
                    <div>
                      <span>输入</span>
                      <h3>{isEncrypting ? '原始内容' : '待解密密文'}</h3>
                    </div>
                    {activeInput && (
                      <button
                        type="button"
                        className="icon-btn"
                        onClick={clearActiveInput}
                        title="清空输入"
                        aria-label="清空输入"
                      >
                        <Trash2 size={14} />
                      </button>
                    )}
                  </div>
                  <textarea
                    value={activeInput}
                    onChange={(event) =>
                      cryptoType === 'symmetric'
                        ? setInputText(event.target.value)
                        : setRsaInputText(event.target.value)
                    }
                    placeholder={
                      isEncrypting
                        ? '在这里输入需要加密的内容…'
                        : '在这里粘贴需要解密的密文…'
                    }
                    spellCheck={false}
                    aria-label={isEncrypting ? '需要加密的内容' : '需要解密的密文'}
                  />
                  <div className="editor-foot">
                    <span>{activeInput.length} 字符</span>
                    <span>
                      {teamTag && isEncrypting ? `将附加 [${teamTag}]` : '内容不会保存'}
                    </span>
                  </div>
                </section>

                <div className="flow-bridge" aria-hidden="true">
                  <div className="flow-line" />
                  <div className="flow-dot">
                    <ArrowRight size={15} />
                  </div>
                </div>

                <section
                  className={`editor-card output-card ${error ? 'is-error' : ''} ${
                    activeOutput && !error ? 'has-result' : ''
                  }`}
                  aria-live="polite"
                >
                  <div className="editor-head">
                    <div>
                      <span>输出</span>
                      <h3>{isEncrypting ? '加密结果' : '解密内容'}</h3>
                    </div>
                    <button
                      type="button"
                      className="copy-btn"
                      onClick={() => handleCopy(activeOutput, 'result')}
                      disabled={!activeOutput}
                    >
                      {copiedTarget === 'result' ? <Check size={13} /> : <Copy size={13} />}
                      {copiedTarget === 'result' ? '已复制' : '复制'}
                    </button>
                  </div>

                  {error ? (
                    <div className="state-box error-box">
                      <AlertTriangle size={22} />
                      <strong>暂时无法处理</strong>
                      <p>{error}</p>
                    </div>
                  ) : activeOutput ? (
                    <textarea
                      className="result-text"
                      readOnly
                      value={activeOutput}
                      spellCheck={false}
                      aria-label="处理结果"
                    />
                  ) : (
                    <div className="state-box empty-box">
                      <div className="state-icon">
                        <ShieldCheck size={21} />
                      </div>
                      <strong>结果会显示在这里</strong>
                      <p>完成左侧配置，再输入需要处理的内容。</p>
                    </div>
                  )}

                  <div className="editor-foot">
                    <span>{activeOutput.length} 字符</span>
                    <span>{activeOutput ? '已在本机完成' : '等待输入'}</span>
                  </div>
                </section>
              </div>
            )}
          </section>
        </section>

        <footer className="page-footer">
          <span>小羊密信</span>
          <i />
          <span>加密、解密与密钥生成均在当前浏览器中完成</span>
        </footer>
      </main>
    </div>
  );
}

function KeyPairView({
  publicKey,
  privateKey,
  copiedTarget,
  onCopy,
}: {
  publicKey: string;
  privateKey: string;
  copiedTarget: CopyTarget;
  onCopy: (text: string, target: CopyTarget) => void;
}) {
  if (!publicKey) {
    return (
      <div className="key-empty">
        <div className="state-icon large" aria-hidden="true">
          <KeyRound size={24} />
        </div>
        <h3>还没有生成密钥</h3>
        <p>点击左侧“生成密钥对”，公钥和私钥会分别显示在这里。</p>
      </div>
    );
  }

  return (
    <div className="key-grid">
      <section className="key-card is-public">
        <div className="key-card-head">
          <div>
            <span>可以分享</span>
            <h3>公钥</h3>
            <p>发给需要向你发送加密消息的人。</p>
          </div>
          <button type="button" className="copy-btn" onClick={() => onCopy(publicKey, 'public')}>
            {copiedTarget === 'public' ? <Check size={13} /> : <Copy size={13} />}
            {copiedTarget === 'public' ? '已复制' : '复制公钥'}
          </button>
        </div>
        <textarea readOnly value={publicKey} spellCheck={false} aria-label="公钥" />
      </section>

      <section className="key-card is-private">
        <div className="key-card-head">
          <div>
            <span>仅自己保存</span>
            <h3>私钥</h3>
            <p>用于解开消息，任何情况下都不要发送给别人。</p>
          </div>
          <button
            type="button"
            className="copy-btn"
            onClick={() => onCopy(privateKey, 'private')}
          >
            {copiedTarget === 'private' ? <Check size={13} /> : <Copy size={13} />}
            {copiedTarget === 'private' ? '已复制' : '复制私钥'}
          </button>
        </div>
        <textarea readOnly value={privateKey} spellCheck={false} aria-label="私钥" />
      </section>
    </div>
  );
}
