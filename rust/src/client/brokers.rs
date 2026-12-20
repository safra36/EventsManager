use crate::rand::random;

// The client's view of the cluster: configured seeds plus the brokers the current broker advertises
pub struct Brokers {
    seeds: Vec<String>,
    advertised: Vec<String>,
}

fn shuffle(l: &[String]) -> Vec<String> {
    let mut keyed: Vec<_> = l.iter().map(|a| (random(), a.clone())).collect();
    keyed.sort_by_key(|x| x.0);
    keyed.into_iter().map(|x| x.1).collect()
}

impl Brokers {
    pub fn new(seeds: Vec<String>) -> Self {
        Brokers { seeds, advertised: Vec::new() }
    }

    pub fn seeds(&self) -> Vec<String> {
        shuffle(&self.seeds)
    }

    pub fn listed(&self, addr: &str) -> bool {
        self.advertised.iter().any(|a| a == addr)
    }

    pub fn update(&mut self, body: &[u8]) {
        if let Ok(l) = serde_json::from_slice::<Vec<serde_json::Value>>(body) {
            self.advertised = l.into_iter().filter_map(|v| v.as_str().map(str::to_string)).collect();
        }
    }

    // Seeds stay in the pool so a fully restarted cluster can still be found
    pub fn pick(&self, avoid: &str) -> String {
        let mut all: Vec<&String> = self.advertised.iter().chain(&self.seeds).collect();
        all.sort();
        all.dedup();
        let ok: Vec<&String> = all.iter().copied().filter(|a| *a != avoid).collect();
        let from = if ok.is_empty() { &all } else { &ok };
        from[random() as usize % from.len()].clone()
    }
}
