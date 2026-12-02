import { StrictMode, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { createPortal } from 'react-dom';
import './index.css';
import App from './App.jsx';
import RealWorldSecurityPanel from './components/RealWorldSecurityPanel.jsx';
import './components/RealWorldSecurityPanel.css';
import './ReferenceDesign.css';

function SecurityMount() {
  const [mount, setMount] = useState(null);
  const [tab, setTab] = useState('repository');
  useEffect(() => { setMount(document.getElementById('live-demo')); }, []);
  if (!mount) return null;
  return createPortal(
    <div className="security-unified-workspace">
      <div className="security-workspace-tabs" role="tablist" aria-label="Security assessment type">
        <button type="button" role="tab" aria-selected={tab === 'repository'} className={tab === 'repository' ? 'selected' : ''} onClick={() => setTab('repository')}>
          GitHub repository scanning
        </button>
        <button type="button" role="tab" aria-selected={tab === 'ai-model'} className={tab === 'ai-model' ? 'selected' : ''} onClick={() => setTab('ai-model')}>
          AI model security
        </button>
      </div>
      <div role="tabpanel" hidden={tab !== 'repository'}><RealWorldSecurityPanel /></div>
      <div role="tabpanel" hidden={tab !== 'ai-model'}>
        <iframe title="AI model security assessment" src="/ai-security/index.html" style={{width:'100%',height:'1450px',border:0,borderRadius:'16px'}} />
      </div>
    </div>, mount
  );
}
createRoot(document.getElementById('root')).render(<StrictMode><App/><SecurityMount/></StrictMode>);
