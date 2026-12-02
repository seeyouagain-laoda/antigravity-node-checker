// Clash Verge 订阅专属脚本模板：节点白名单过滤 + 清理信息假节点 + 精简为唯一策略组并自动重映射规则
// 可通过 `python probe_agy.py --export-verge ...` 自动填充 allowList 生成，也可手动维护下方 allowList。

function main(config, profileName) {
  // 1. 在此处填入经实测筛选留用的节点名称（留空数组 [] 表示只过滤信息节点并合并为单组）
  var allowList = [
    // '示例：AWS日本01',
    // '示例：AWS日本02'
  ];

  var skipRegex = /^(剩余流量|套餐到期|距离下次重置|官网|电报群|防失联|最新网址)/;
  var proxies = config.proxies || [];
  var proxyMap = {};
  var cleanAll = [];

  for (var i = 0; i < proxies.length; i++) {
    var p = proxies[i];
    if (!p || !p.name || skipRegex.test(String(p.name))) continue;
    proxyMap[p.name] = p;
    cleanAll.push(p);
  }

  var keptProxies = [];
  if (allowList.length > 0) {
    for (var a = 0; a < allowList.length; a++) {
      if (proxyMap[allowList[a]]) keptProxies.push(proxyMap[allowList[a]]);
    }
  }
  if (keptProxies.length === 0) keptProxies = cleanAll;
  if (keptProxies.length === 0) return config;

  config.proxies = keptProxies;
  var nodeNames = [];
  var validTargets = { DIRECT: true, REJECT: true, PASS: true };
  for (var n = 0; n < keptProxies.length; n++) {
    nodeNames.push(keptProxies[n].name);
    validTargets[keptProxies[n].name] = true;
  }

  // 2. 只保留唯一一个 select 主策略组，防止不同规则路由到不同节点导致 IP 漂移
  var mainGroup = '节点选择';
  validTargets[mainGroup] = true;
  config['proxy-groups'] = [
    {
      name: mainGroup,
      type: 'select',
      proxies: nodeNames
    }
  ];

  // 3. 将原规则引用的多策略组重映射到唯一主组（广告拦截保留 REJECT），避免配置校验报错
  var rules = config.rules || [];
  var rewritten = [];
  for (var k = 0; k < rules.length; k++) {
    var parts = String(rules[k]).split(',');
    if (parts.length >= 2) {
      var idx = (parts[parts.length - 1] === 'no-resolve' || parts[parts.length - 1] === 'resolve')
        ? parts.length - 2
        : parts.length - 1;
      if (idx >= 1) {
        var tgt = parts[idx];
        if (/广告|AD|Reject/i.test(tgt)) {
          parts[idx] = 'REJECT';
        } else if (!validTargets[tgt]) {
          parts[idx] = mainGroup;
        }
      }
      rewritten.push(parts.join(','));
    } else {
      rewritten.push(rules[k]);
    }
  }
  config.rules = rewritten;
  return config;
}
