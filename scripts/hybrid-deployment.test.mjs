import test from 'node:test';
import assert from 'node:assert/strict';
import { hybridDeploymentEnabled } from './compact-runtime.mjs';

test('local deployment opts in explicitly and survives restart', () => {
  assert.equal(hybridDeploymentEnabled('SESSION_KEY=unrelated\n',{}),false);
  for (const mode of ['strict','migration']) {
    const saved = 'MILVAGO_AGENT_CHANNEL_MODE='+mode+'\r\nMILVAGO_HYBRID_DIRECTORY=/private/channel\r\n';
    assert.equal(hybridDeploymentEnabled(saved,{}),true);
    assert.equal(hybridDeploymentEnabled(saved,{MILVAGO_AGENT_CHANNEL_MODE:mode}),true);
    assert.throws(()=>hybridDeploymentEnabled(saved,{MILVAGO_AGENT_CHANNEL_MODE:''}));
    assert.throws(()=>hybridDeploymentEnabled(saved,{MILVAGO_AGENT_CHANNEL_MODE:mode==='strict'?'migration':'strict'}));
    assert.throws(()=>hybridDeploymentEnabled(saved+saved,{}));
  }
  for(const entry of ['typo','off','strict#','']) {
    assert.throws(()=>hybridDeploymentEnabled('MILVAGO_AGENT_CHANNEL_MODE='+entry+'\n',{}));
  }
  assert.throws(()=>hybridDeploymentEnabled('MILVAGO_HYBRID_DIRECTORY=/private/channel\n',{}));
  assert.throws(()=>hybridDeploymentEnabled('',{MILVAGO_AGENT_CHANNEL_MODE:'migration'}));
});
