use crate::rules::{self, Rule};

pub const MAX_CHANGES: usize = 200;
/// The generated script travels as one OpenSSH argument; Windows caps a process command
/// line at 32767 UTF-16 units. Keep a generous margin so even multi-byte comments fit.
pub const MAX_SCRIPT_BYTES: usize = 24_000;

/// A rule staged for the next confirmed batch. Nothing is executed until the
/// whole batch is reviewed and the user presses Confirm.
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    Add(Rule),
    Replace { original: Rule, updated: Rule },
    Delete(Rule),
}

/// Identifies a loaded rule by its position in the snapshot and its exact full spec.
pub fn key(rule: &Rule) -> String {
    format!("{}\u{1f}{}\u{1f}{}", rule.chain, rule.number, rule.spec)
}

#[derive(Default, Clone, Debug, PartialEq)]
pub struct Batch {
    changes: Vec<Change>,
}

impl Batch {
    pub fn len(&self) -> usize {
        self.changes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    pub fn changes(&self) -> &[Change] {
        &self.changes
    }

    pub fn clear(&mut self) {
        self.changes.clear();
    }

    pub fn remove(&mut self, index: usize) {
        if index < self.changes.len() {
            self.changes.remove(index);
        }
    }

    pub fn add_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| matches!(c, Change::Add(_)))
            .count()
    }

    pub fn replace_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| matches!(c, Change::Replace { .. }))
            .count()
    }

    pub fn delete_count(&self) -> usize {
        self.changes
            .iter()
            .filter(|c| matches!(c, Change::Delete(_)))
            .count()
    }

    pub fn replace_index(&self, original: &Rule) -> Option<usize> {
        let wanted = key(original);
        self.changes.iter().position(
            |c| matches!(c, Change::Replace { original, .. } if key(original) == wanted),
        )
    }

    pub fn delete_index(&self, original: &Rule) -> Option<usize> {
        let wanted = key(original);
        self.changes
            .iter()
            .position(|c| matches!(c, Change::Delete(rule) if key(rule) == wanted))
    }

    #[cfg(test)]
    pub fn add_index(&self, added: &Rule) -> Option<usize> {
        let wanted = key(added);
        self.changes
            .iter()
            .rposition(|c| matches!(c, Change::Add(rule) if key(rule) == wanted))
    }

    /// The replacement currently staged for a loaded rule, if any.
    pub fn updated_for(&self, original: &Rule) -> Option<&Rule> {
        self.replace_index(original).and_then(|i| match &self.changes[i] {
            Change::Replace { updated, .. } => Some(updated),
            _ => None,
        })
    }

    fn ensure_room(&self) -> Result<(), String> {
        if self.changes.len() >= MAX_CHANGES {
            Err(format!("待应用变更已达上限（{MAX_CHANGES} 项），请先应用或清空队列"))
        } else {
            Ok(())
        }
    }

    pub fn queue_new(&mut self, mut rule: Rule) -> Result<(), String> {
        self.ensure_room()?;
        rule.number = 0;
        // Validate the rule now so a broken rule never reaches the confirmation page.
        rule.action("nat", false)?;
        self.changes.push(Change::Add(rule));
        Ok(())
    }

    /// Stages an edit. Returns `false` when the edited rule is equivalent to the original,
    /// in which case any previous replacement is simply removed.
    pub fn queue_edit(&mut self, original: Rule, mut updated: Rule) -> Result<bool, String> {
        if original.number == 0 {
            return Err("只能修改已从服务器读取的规则".into());
        }
        if updated.chain != original.chain {
            return Err("修改规则时不能更换链".into());
        }
        updated.number = original.number;
        // Validate early with a harmless table choice; the command shape is table independent.
        let candidate = updated.action("nat", false)?;
        let before = original.action("nat", false)?;
        let same = candidate == before;
        if let Some(pos) = self.replace_index(&original) {
            if same {
                self.changes.remove(pos);
                return Ok(false);
            }
            self.changes[pos] = Change::Replace { original, updated };
            return Ok(true);
        }
        if let Some(pos) = self.delete_index(&original) {
            // Editing a rule that was staged for deletion turns the deletion into a replacement.
            self.changes.remove(pos);
        }
        if same {
            return Ok(false);
        }
        self.ensure_room()?;
        self.changes.push(Change::Replace { original, updated });
        Ok(true)
    }

    /// Stages a rule for deletion, or cancels a deletion that was already staged.
    pub fn toggle_delete(&mut self, rule: &Rule) -> Result<bool, String> {
        if let Some(pos) = self.delete_index(rule) {
            self.changes.remove(pos);
            return Ok(false);
        }
        // A deletion supersedes a staged replacement for the same rule.
        if let Some(pos) = self.replace_index(rule) {
            self.changes.remove(pos);
        }
        if rule.number == 0 {
            return Err("只能删除已从服务器读取的规则".into());
        }
        self.ensure_room()?;
        rule.action("nat", true)?;
        self.changes.push(Change::Delete(rule.clone()));
        Ok(true)
    }

    /// Loads a staged addition back into the editor, removing it from the queue.
    pub fn take_add(&mut self, index: usize) -> Option<Rule> {
        match self.changes.get(index) {
            Some(Change::Add(_)) => match self.changes.remove(index) {
                Change::Add(rule) => Some(rule),
                _ => None,
            },
            _ => None,
        }
    }

    /// Ordered iptables commands for the batch.
    ///
    /// Replacements run first while original line numbers are still valid, then exact-match
    /// deletions, then appends. All commands target one table and are returned as `iptables ...`.
    pub fn commands(&self, table: &str) -> Result<Vec<String>, String> {
        let mut commands = Vec::with_capacity(self.changes.len() * 2);
        // 1. Replacements (`-R chain number`), keeping snapshot numbering intact.
        for change in &self.changes {
            if let Change::Replace { original, updated } = change {
                if original.number == 0 {
                    return Err("不能替换未从服务器读取的规则".into());
                }
                if updated.chain != original.chain {
                    return Err("修改规则时不能更换链".into());
                }
                let mut rule = updated.clone();
                rule.number = original.number;
                commands.push(rule.action(table, false)?);
            }
        }
        // 2. Exact-match deletions. Deletions never rely on a possibly shifted line number.
        for change in &self.changes {
            if let Change::Delete(original) = change {
                commands.push(original.action(table, true)?);
            }
        }
        // 3. Appends. A rule created in the editor is always placed at the end of its chain.
        for change in &self.changes {
            if let Change::Add(added) = change {
                let mut rule = added.clone();
                rule.number = 0;
                commands.push(rule.action(table, false)?);
            }
        }
        Ok(commands)
    }

    /// The complete guarded script. The snapshot guard aborts the whole script if the
    /// live table no longer matches what the user reviewed.
    pub fn script(&self, table: &str, snapshot: &str) -> Result<String, String> {
        let commands = self.commands(table)?;
        if commands.is_empty() {
            return Err("没有待应用的变更".into());
        }
        let script = rules::guarded(table, snapshot, &commands.join("\n"));
        if script.len() > MAX_SCRIPT_BYTES {
            return Err(format!(
                "待应用脚本过长（{} 字节，上限 {MAX_SCRIPT_BYTES} 字节），请分多批应用。",
                script.len()
            ));
        }
        Ok(script)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows() -> Vec<Rule> {
        let (_, rows) = rules::parse(
            "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
             -A PREROUTING -p tcp -m tcp --dport 443 -j DNAT --to-destination 10.0.0.2:8443\n\
             -A PREROUTING -s 192.0.2.0/24 -j RETURN\n\
             -A POSTROUTING -s 10.0.0.0/24 -o eth0 -j SNAT --to-source 198.51.100.10\n\
             -A POSTROUTING -j MASQUERADE\n",
        )
        .unwrap();
        rows
    }

    fn snat() -> Rule {
        let mut rule = Rule::new("SNAT");
        rule.to = "203.0.113.9".into();
        rule.comment = "office uplink".into();
        rule
    }

    #[test]
    fn replacements_run_first_then_deletes_then_appends() {
        let rows = rows();
        let mut batch = Batch::default();
        // Replace POSTROUTING #1, delete PREROUTING #2, add a new SNAT.
        let mut edited = rows[2].clone();
        edited.to = "198.51.100.20".into();
        assert!(batch.queue_edit(rows[2].clone(), edited).unwrap());
        assert!(batch.toggle_delete(&rows[1]).unwrap());
        batch.queue_new(snat()).unwrap();
        let commands = batch.commands("nat").unwrap();
        assert_eq!(commands.len(), 3);
        assert!(commands[0].starts_with("iptables -t nat -R POSTROUTING 1 "));
        assert!(commands[0].contains("--to-source 198.51.100.20"));
        assert!(commands[1].starts_with("iptables -t nat -D PREROUTING -s 192.0.2.0/24 -j RETURN"));
        assert!(commands[2].starts_with("iptables -t nat -A POSTROUTING "));
        assert!(commands[2].contains("--to-source 203.0.113.9"));
        assert!(commands[2].contains("office uplink"));
        // Every generated command is shell-quoted and goes through sudo in the final script.
        let script = batch.script("nat", "-P PREROUTING ACCEPT\n").unwrap();
        assert!(script.contains("sha256sum"));
        assert!(script.contains("Rules changed; refresh first"));
        assert!(script.contains("\niptables -t nat -R POSTROUTING 1 "));
        assert!(script.contains("\niptables -t nat -A POSTROUTING "));
    }

    #[test]
    fn preview_specs_are_rendered_for_form_based_rules() {
        let added = snat();
        assert!(added.spec.is_empty(), "form rules do not store a raw spec");
        let shown = added.rendered_spec();
        assert!(shown.contains("-o eth0") || shown.contains("--to-source 203.0.113.9"));
        assert!(shown.contains("office uplink"));
        let mut edited = rows()[2].clone();
        edited.to = "198.51.100.77".into();
        assert!(edited.rendered_spec().contains("--to-source 198.51.100.77"));
        assert!(!edited.rendered_spec().contains("198.51.100.10"));
        // Advanced rules keep their raw extended arguments for previews.
        let advanced = rows()[1].clone();
        assert!(advanced.advanced);
        assert_eq!(advanced.rendered_spec(), advanced.spec);
    }

    #[test]
    fn two_replacements_keep_original_numbers_even_after_a_delete() {
        let rows = rows();
        let mut batch = Batch::default();
        let mut first = rows[0].clone();
        first.dport = "8443".into();
        first.to = "10.0.0.3:9443".into();
        let mut last = rows[2].clone();
        last.to = "198.51.100.30".into();
        batch.queue_edit(rows[0].clone(), first).unwrap();
        batch.toggle_delete(&rows[1]).unwrap();
        batch.queue_edit(rows[2].clone(), last).unwrap();
        let commands = batch.commands("nat").unwrap();
        assert!(commands[0].starts_with("iptables -t nat -R PREROUTING 1 "));
        assert!(commands[1].starts_with("iptables -t nat -R POSTROUTING 1 "));
        assert!(commands[2].starts_with("iptables -t nat -D PREROUTING -s 192.0.2.0/24"));
    }

    #[test]
    fn toggling_and_re_editing_are_idempotent() {
        let rows = rows();
        let mut batch = Batch::default();
        assert!(batch.toggle_delete(&rows[1]).unwrap());
        assert_eq!(batch.delete_count(), 1);
        assert!(!batch.toggle_delete(&rows[1]).unwrap());
        assert!(batch.is_empty());

        let mut edited = rows[2].clone();
        edited.to = "198.51.100.20".into();
        assert!(batch.queue_edit(rows[2].clone(), edited.clone()).unwrap());
        assert_eq!(batch.replace_count(), 1);
        edited.to = "198.51.100.21".into();
        assert!(batch.queue_edit(rows[2].clone(), edited).unwrap());
        assert_eq!(batch.replace_count(), 1, "second edit must update in place");
        assert!(batch.toggle_delete(&rows[2]).unwrap());
        assert_eq!(batch.replace_count(), 0, "delete supersedes a pending edit");
        assert_eq!(batch.delete_count(), 1);
        // Staging an edit for a rule pending deletion turns the deletion into a replacement.
        let mut again = rows[2].clone();
        again.to = "198.51.100.22".into();
        assert!(batch.queue_edit(rows[2].clone(), again).unwrap());
        assert_eq!(batch.delete_count(), 0);
        assert_eq!(batch.replace_count(), 1);
    }

    #[test]
    fn unchanged_edit_removes_pending_replacement() {
        let rows = rows();
        let mut batch = Batch::default();
        let mut edited = rows[2].clone();
        edited.to = "198.51.100.20".into();
        assert!(batch.queue_edit(rows[2].clone(), edited).unwrap());
        assert!(!batch.queue_edit(rows[2].clone(), rows[2].clone()).unwrap());
        assert!(batch.is_empty());
    }

    #[test]
    fn staged_additions_can_be_taken_back_into_the_editor() {
        let mut batch = Batch::default();
        batch.queue_new(snat()).unwrap();
        assert_eq!(batch.add_count(), 1);
        let index = batch.add_index(&snat()).unwrap();
        let taken = batch.take_add(index).unwrap();
        assert_eq!(taken.to, "203.0.113.9");
        assert!(batch.is_empty());
        assert!(batch.take_add(0).is_none());
    }

    #[test]
    fn advanced_rules_are_quoted_and_deleted_by_full_spec() {
        let (_, rows) = rules::parse(
            "-P PREROUTING ACCEPT\n-A PREROUTING -s 192.0.2.10 -m comment --comment \"LAN 'network' $HOME\" -j RETURN\n",
        )
        .unwrap();
        let mut batch = Batch::default();
        batch.toggle_delete(&rows[0]).unwrap();
        let commands = batch.commands("nat").unwrap();
        let args = shell_words::split(&commands[0]).unwrap();
        assert_eq!(args[0], "iptables");
        assert!(args.contains(&"LAN 'network' $HOME".to_string()));
        assert!(commands[0].starts_with("iptables -t nat -D PREROUTING -s 192.0.2.10"));
    }

    #[test]
    fn batch_limits_and_empty_errors_are_enforced() {
        let mut batch = Batch::default();
        assert!(batch.commands("nat").unwrap().is_empty());
        assert!(batch.script("nat", "").is_err());
        for i in 0..MAX_CHANGES {
            let mut rule = snat();
            rule.to = format!("203.0.113.{}", (i % 250) + 1);
            rule.comment = format!("r{i}");
            batch.queue_new(rule).unwrap();
        }
        assert!(batch.queue_new(snat()).is_err());
        assert_eq!(batch.len(), MAX_CHANGES);
        batch.remove(0);
        assert_eq!(batch.len(), MAX_CHANGES - 1);
    }

    #[test]
    fn oversized_scripts_are_rejected_before_they_can_overflow_the_command_line() {
        let mut batch = Batch::default();
        // A single advanced rule may carry a very long comment; each staged copy adds it again.
        let long_comment = "x".repeat(200);
        for _ in 0..MAX_CHANGES {
            let rule = Rule {
                chain: "POSTROUTING".into(),
                advanced: true,
                spec: format!("-j SNAT --to-source 203.0.113.1 -m comment --comment {long_comment}"),
                ..Default::default()
            };
            batch.queue_new(rule).unwrap();
        }
        // Commands alone are valid, but the guarded script is over the transport budget.
        assert!(batch.commands("nat").is_ok());
        let error = batch.script("nat", "-P POSTROUTING ACCEPT\n").unwrap_err();
        assert!(error.contains("待应用脚本过长"), "{error}");
        // A small batch of the same rules still works.
        let mut small = Batch::default();
        small
            .queue_new(Rule {
                chain: "POSTROUTING".into(),
                advanced: true,
                spec: "-j SNAT --to-source 203.0.113.1".into(),
                ..Default::default()
            })
            .unwrap();
        assert!(small.script("nat", "-P POSTROUTING ACCEPT\n").unwrap().len() < MAX_SCRIPT_BYTES);
    }

    #[test]
    fn invalid_rules_never_enter_the_queue() {
        let mut batch = Batch::default();
        let mut bad = Rule::new("SNAT");
        bad.to = "not-an-ip".into();
        assert!(batch.queue_new(bad.clone()).is_err());
        assert!(batch.is_empty());
        let rows = rows();
        let mut bad_edit = rows[2].clone();
        bad_edit.to = "999.1.1.1".into();
        assert!(batch.queue_edit(rows[2].clone(), bad_edit).is_err());
        assert!(batch.is_empty());
        // Replacements cannot silently move a rule into another chain.
        let mut moved = rows[2].clone();
        moved.chain = "PREROUTING".into();
        assert!(batch.queue_edit(rows[2].clone(), moved).is_err());
    }
}
