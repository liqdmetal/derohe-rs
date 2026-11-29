use dero_crypto::block::Block;
use dero_crypto::graviton::{tree_keys, Tree};
use dero_crypto::transaction::Transaction;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::Path;
use std::sync::Arc;

type Hash = [u8; 32];
type View = HashMap<Hash, (Hash, Arc<Tree>)>;
type Entries = Vec<(String, String)>;
type StoredViews = (
    u8,
    Vec<(u64, String, BTreeMap<String, String>)>,
    BTreeMap<String, Entries>,
);

pub(super) const WINDOW: usize = 64;

/// Contract storage after each applied canonical block. Unchanged trees are shared.
pub(super) struct ContractViews {
    views: VecDeque<(u64, Hash, View)>,
    complete: bool,
}

impl ContractViews {
    pub fn new() -> Self {
        Self {
            views: VecDeque::new(),
            complete: true,
        }
    }

    /// A peer block without all bodies cannot establish subsequent contract state.
    pub fn mark_incomplete(&mut self) {
        self.complete = false;
    }

    pub fn is_complete(&self) -> bool {
        self.complete
    }

    pub fn record(&mut self, topo: u64, block: Hash, trees: &HashMap<Hash, Tree>) {
        if !self.complete {
            return;
        }
        if self
            .views
            .back()
            .is_some_and(|(h, id, _)| (*h, *id) == (topo, block))
        {
            return;
        }
        let previous = self.views.back().map(|(_, _, v)| v);
        let mut view = HashMap::with_capacity(trees.len());
        for (scid, tree) in trees {
            let root = tree.hash();
            let shared = previous
                .and_then(|v| v.get(scid))
                .filter(|(hash, _)| hash == &root)
                .map(|(_, t)| Arc::clone(t))
                .unwrap_or_else(|| Arc::new(tree.clone()));
            view.insert(*scid, (root, shared));
        }
        self.views.push_back((topo, block, view));
        if self.views.len() > WINDOW {
            self.views.pop_front();
        }
    }

    pub fn get(&self, topo: u64, block: Hash, scid: &Hash) -> Result<Option<&Tree>, &'static str> {
        let (_, _, view) = self
            .views
            .iter()
            .rev()
            .find(|(h, b, _)| (*h, *b) == (topo, block))
            .ok_or("contract state unavailable at requested topoheight")?;
        Ok(view.get(scid).map(|(_, t)| t.as_ref()))
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        if !self.complete {
            return Err("cannot checkpoint incomplete contract state".into());
        }
        let mut roots = BTreeMap::new();
        let mut views = Vec::new();
        for (h, block, view) in &self.views {
            let mut ids = BTreeMap::new();
            for (id, (root, tree)) in view {
                let root = hex::encode(root);
                ids.insert(hex::encode(id), root.clone());
                roots.entry(root).or_insert_with(|| {
                    tree_keys(tree)
                        .iter()
                        .filter_map(|k| tree.get(k).map(|v| (hex::encode(k), hex::encode(v))))
                        .collect::<Entries>()
                });
            }
            views.push((*h, hex::encode(block), ids));
        }
        let checkpoint: StoredViews = (1, views, roots);
        let tmp = dir.join("contract-views.json.tmp");
        let bytes = serde_json::to_vec(&checkpoint).map_err(|e| e.to_string())?;
        std::fs::write(&tmp, bytes).map_err(|e| e.to_string())?;
        std::fs::rename(tmp, dir.join("contract-views.json")).map_err(|e| e.to_string())
    }

    pub fn restore(
        &mut self,
        dir: &Path,
        blocks: &[(Block, Vec<Transaction>)],
    ) -> Result<HashMap<Hash, Tree>, String> {
        let bytes = std::fs::read(dir.join("contract-views.json")).map_err(|e| e.to_string())?;
        let (version, views, encoded): StoredViews =
            serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if version != 1 || views.len() > WINDOW || views.len() > blocks.len() {
            return Err("invalid contract checkpoint window".into());
        }
        if !blocks.is_empty() && views.is_empty() {
            return Err("missing contract checkpoint tip".into());
        }
        let mut trees = HashMap::new();
        for (root, entries) in encoded {
            let hash = decode_hash(&root)?;
            let mut tree = Tree::new("contract");
            for (k, v) in entries {
                tree.put(
                    &hex::decode(k).map_err(|e| e.to_string())?,
                    &hex::decode(v).map_err(|e| e.to_string())?,
                );
            }
            if tree.hash() != hash {
                return Err("contract checkpoint tree hash mismatch".into());
            }
            trees.insert(hash, Arc::new(tree));
        }
        let start = blocks.len() - views.len();
        let mut restored = Self::new();
        for (index, (topo, block, ids)) in views.into_iter().enumerate() {
            let block = decode_hash(&block)?;
            if topo != (start + index) as u64 || block != blocks[start + index].0.get_hash() {
                return Err("contract checkpoint does not match canonical blocks".into());
            }
            let mut view = HashMap::new();
            for (id, root) in ids {
                let hash = decode_hash(&root)?;
                let tree = trees.get(&hash).ok_or("missing contract checkpoint tree")?;
                view.insert(decode_hash(&id)?, (hash, Arc::clone(tree)));
            }
            restored.views.push_back((topo, block, view));
        }
        let tip = restored
            .views
            .back()
            .map(|(_, _, v)| v.iter().map(|(id, (_, t))| (*id, (**t).clone())).collect())
            .unwrap_or_default();
        *self = restored;
        Ok(tip)
    }
}

fn decode_hash(value: &str) -> Result<Hash, String> {
    hex::decode(value)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "invalid hash length".into())
}
