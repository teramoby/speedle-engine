//! Compressed byte trie. Nodes live in an arena so long chains of nested
//! prefixes do not consume the call stack during construction or destruction.
#[derive(Default)]
pub(crate) struct Radix(Vec<Node>);
#[derive(Default)]
struct Node {
    label: Vec<u8>,
    values: Vec<usize>,
    children: Vec<usize>,
}
impl Radix {
    pub fn insert(&mut self, mut key: &[u8], value: usize) {
        let nodes = &mut self.0;
        if nodes.is_empty() {
            nodes.push(Node::default());
        }
        let mut parent = 0;
        while let Some(first) = key.first() {
            let child = nodes[parent]
                .children
                .iter()
                .copied()
                .find(|&i| nodes[i].label[0] == *first);
            let Some(child) = child else {
                let id = nodes.len();
                nodes.push(Node {
                    label: key.to_vec(),
                    values: vec![value],
                    ..Node::default()
                });
                nodes[parent].children.push(id);
                return;
            };
            let shared = nodes[child]
                .label
                .iter()
                .zip(key)
                .take_while(|(a, b)| a == b)
                .count();
            if shared < nodes[child].label.len() {
                let mut old = std::mem::take(&mut nodes[child]);
                let tail = old.label.split_off(shared);
                nodes[child].label = std::mem::replace(&mut old.label, tail);
                let id = nodes.len();
                nodes.push(old);
                nodes[child].children.push(id);
            }
            parent = child;
            key = &key[shared..];
        }
        nodes[parent].values.push(value);
    }

    pub fn collect(&self, mut key: impl Iterator<Item = u8>, out: &mut Vec<usize>) {
        let Some(mut node) = self.0.first() else {
            return;
        };
        while let Some(first) = key.next() {
            let Some(child) = node
                .children
                .iter()
                .map(|&i| &self.0[i])
                .find(|n| n.label[0] == first)
            else {
                return;
            };
            if !child.label[1..].iter().all(|&b| key.next() == Some(b)) {
                return;
            }
            out.extend_from_slice(&child.values);
            node = child;
        }
    }
}
