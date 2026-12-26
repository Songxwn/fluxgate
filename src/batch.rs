use crate::rules::{self, Rule};

pub const MAX_CHANGES: usize = 200;
/// Commands are injected into an interactive terminal through a heredoc. Terminals are in
/// canonical mode, so a single input line must stay well below MAX_CANON (4096 bytes).
/// The total script cap keeps one batch from flooding the terminal.
pub const MAX_SCRIPT_BYTES: usize = 24_000;
pub const MAX_COMMAND_LINE_BYTES: usize = 3500;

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

    fn ensure_room_for(&self, count: usize) -> Result<(), String> {
        if self.changes.len() + count > MAX_CHANGES {
            Err(format!("待应用变更已达上限（{MAX_CHANGES} 项），请先应用或清空队列"))
        } else {
            Ok(())
        }
    }

    fn ensure_room(&self) -> Result<(), String> {
        self.ensure_room_for(1)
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

    /// Stages both rules of a DNAT/SNAT pair together. Either both enter the queue or
    /// neither does (queue capacity and both rule specs are validated first).
    pub fn queue_pair(&mut self, mut dnat: Rule, mut snat: Rule) -> Result<(), String> {
        self.ensure_room_for(2)?;
        dnat.number = 0;
        snat.number = 0;
        dnat.action("nat", false)?;
        snat.action("nat", false)?;
        self.changes.push(Change::Add(dnat));
        self.changes.push(Change::Add(snat));
        Ok(())
    }

    fn put_replace(&mut self, original: Rule, updated: Rule) {
        if let Some(pos) = self.replace_index(&original) {
            self.changes[pos] = Change::Replace { original, updated };
            return;
        }
        if let Some(pos) = self.delete_index(&original) {
            self.changes.remove(pos);
        }
        self.changes.push(Change::Replace { original, updated });
    }

    /// Removes a pending replacement (or a pending deletion) for one rule.
    fn clear_change_for(&mut self, original: &Rule) {
        if let Some(pos) = self.replace_index(original) {
            self.changes.remove(pos);
            return;
        }
        if let Some(pos) = self.delete_index(original) {
            self.changes.remove(pos);
        }
    }

    /// Stages an edit for both rules of a pair atomically. Returns whether each rule
    /// actually changed; unchanged rules have any pending edit/deletion removed.
    pub fn queue_pair_edit(
        &mut self,
        original_dnat: Rule,
        mut updated_dnat: Rule,
        original_snat: Rule,
        mut updated_snat: Rule,
    ) -> Result<(bool, bool), String> {
        let mut candidate = |original: &Rule, updated: &mut Rule| -> Result<bool, String> {
            if original.number == 0 {
                return Err("只能修改已从服务器读取的规则".into());
            }
            if updated.chain != original.chain {
                return Err("修改规则时不能更换链".into());
            }
            updated.number = original.number;
            let after = updated.action("nat", false)?;
            let before = original.action("nat", false)?;
            Ok(after == before)
        };
        let same_dnat = candidate(&original_dnat, &mut updated_dnat)?;
        let same_snat = candidate(&original_snat, &mut updated_snat)?;
        let mut needed = 0usize;
        for (original, same) in [(&original_dnat, same_dnat), (&original_snat, same_snat)] {
            if !same
                && self.replace_index(original).is_none()
                && self.delete_index(original).is_none()
            {
                needed += 1;
            }
        }
        self.ensure_room_for(needed)?;

        let changed_dnat = if same_dnat {
            self.clear_change_for(&original_dnat);
            false
        } else {
            self.put_replace(original_dnat, updated_dnat);
            true
        };
        let changed_snat = if same_snat {
            self.clear_change_for(&original_snat);
            false
        } else {
            self.put_replace(original_snat, updated_snat);
            true
        };
        Ok((changed_dnat, changed_snat))
    }

    /// Stages both rules for deletion, or cancels the deletion when both are already
    /// staged. A pending replacement for either rule is superseded by the deletion.
    pub fn toggle_pair_delete(&mut self, dnat: &Rule, snat: &Rule) -> Result<bool, String> {
        if dnat.number == 0 || snat.number == 0 {
            return Err("只能删除已从服务器读取的规则".into());
        }
        dnat.action("nat", true)?;
        snat.action("nat", true)?;
        let dnat_deleted = self.delete_index(dnat).is_some();
        let snat_deleted = self.delete_index(snat).is_some();
        if dnat_deleted && snat_deleted {
            self.clear_change_for(dnat);
            self.clear_change_for(snat);
            return Ok(false);
        }
        let mut needed = 0usize;
        for (rule, deleted) in [(dnat, dnat_deleted), (snat, snat_deleted)] {
            if !deleted
                && self.delete_index(rule).is_none()
                && self.replace_index(rule).is_none()
            {
                needed += 1;
            }
        }
        self.ensure_room_for(needed)?;
        for rule in [dnat, snat] {
            if self.delete_index(rule).is_some() {
                continue;
            }
            if let Some(pos) = self.replace_index(rule) {
                self.changes.remove(pos);
            }
            self.changes.push(Change::Delete(rule.clone()));
        }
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
        if let Some(line) = commands
            .iter()
            .find(|line| line.len() > MAX_COMMAND_LINE_BYTES)
        {
            return Err(format!(
                "单条规则命令过长（{} 字节，上限 {MAX_COMMAND_LINE_BYTES} 字节），请缩短备注或参数。",
                line.len()
            ));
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
    use crate::pairs::{build_pair, PairForm};

    const PAIR_EXAMPLE: &str = "-P PREROUTING ACCEPT\n-P POSTROUTING ACCEPT\n\
-A PREROUTING -s 103.236.56.202/32 -d 122.9.62.176/32 -p tcp -m tcp --dport 51001 -j DNAT --to-destination 172.29.10.246:2307\n\
-A POSTROUTING -s 103.236.56.202/32 -d 172.29.10.246/32 -p tcp -m tcp --dport 2307 -j SNAT --to-source 192.168.252.114\n";

    fn pair_originals() -> (Rule, Rule) {
        let rows = rules::parse(PAIR_EXAMPLE).unwrap().1;
        (rows[0].clone(), rows[1].clone())
    }

    fn pair_form() -> PairForm {
        let (dnat, snat) = pair_originals();
        PairForm::from_rules(&dnat, &snat)
    }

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
    fn pair_creation_stages_dnat_then_snat_atomically() {
        let (dnat, snat) = build_pair(&pair_form()).unwrap();
        let mut batch = Batch::default();
        batch.queue_pair(dnat.clone(), snat.clone()).unwrap();
        assert_eq!(batch.add_count(), 2);
        let commands = batch.commands("nat").unwrap();
        assert_eq!(commands.len(), 2);
        assert!(commands[0].starts_with("iptables -t nat -A PREROUTING -p tcp -s 103.236.56.202/32 -d 122.9.62.176/32"));
        assert!(commands[0].contains("-j DNAT --to-destination 172.29.10.246:2307"));
        assert!(commands[1].starts_with("iptables -t nat -A POSTROUTING -p tcp -s 103.236.56.202/32 -d 172.29.10.246/32"));
        assert!(commands[1].contains("-j SNAT --to-source 192.168.252.114"));
        // A pair never enters the queue half-way when only one slot is left.
        let mut full = Batch::default();
        for i in 0..MAX_CHANGES - 1 {
            let mut rule = snat_filler(i);
            rule.to = format!("203.0.113.{}", (i % 250) + 1);
            full.queue_new(rule).unwrap();
        }
        assert!(full.queue_pair(dnat, snat).is_err());
        assert_eq!(full.len(), MAX_CHANGES - 1);
        assert_eq!(full.add_count(), MAX_CHANGES - 1);
    }

    fn snat_filler(index: usize) -> Rule {
        let mut rule = Rule::new("SNAT");
        rule.to = "203.0.113.1".into();
        rule.comment = format!("fill-{index}");
        rule
    }

    #[test]
    fn pair_edit_replaces_both_rules_and_reverting_is_a_noop() {
        let (orig_dnat, orig_snat) = pair_originals();
        let mut form = pair_form();
        form.ext_port = "51002".into();
        form.int_port = "2308".into();
        form.snat_to = "192.168.252.115".into();
        let (new_dnat, new_snat) = build_pair(&form).unwrap();
        let mut batch = Batch::default();
        let changed = batch
            .queue_pair_edit(orig_dnat.clone(), new_dnat, orig_snat.clone(), new_snat)
            .unwrap();
        assert_eq!(changed, (true, true));
        assert_eq!(batch.replace_count(), 2);
        let commands = batch.commands("nat").unwrap();
        assert_eq!(commands.len(), 2);
        assert!(commands[0].starts_with("iptables -t nat -R PREROUTING 1 "));
        assert!(commands[0].contains("--dport 51002"));
        assert!(commands[0].contains("--to-destination 172.29.10.246:2308"));
        assert!(commands[1].starts_with("iptables -t nat -R POSTROUTING 1 "));
        assert!(commands[1].contains("--dport 2308"));
        assert!(commands[1].contains("--to-source 192.168.252.115"));
        // Applying the original values removes both staged replacements.
        let (same_dnat, same_snat) = build_pair(&pair_form()).unwrap();
        let changed = batch
            .queue_pair_edit(orig_dnat.clone(), same_dnat, orig_snat.clone(), same_snat)
            .unwrap();
        assert_eq!(changed, (false, false));
        assert!(batch.is_empty());
        // Editing the pair again and then staging a pair deletion: deletion supersedes both edits.
        let (new_dnat, new_snat) = build_pair(&form).unwrap();
        batch
            .queue_pair_edit(orig_dnat.clone(), new_dnat, orig_snat.clone(), new_snat)
            .unwrap();
        assert!(batch.toggle_pair_delete(&orig_dnat, &orig_snat).unwrap());
        assert_eq!(batch.replace_count(), 0);
        assert_eq!(batch.delete_count(), 2);
        let commands = batch.commands("nat").unwrap();
        assert!(commands[0].starts_with("iptables -t nat -D PREROUTING -p tcp -s 103.236.56.202/32"));
        assert!(commands[0].contains("--to-destination 172.29.10.246:2307"));
        assert!(commands[1].starts_with("iptables -t nat -D POSTROUTING -p tcp -s 103.236.56.202/32"));
        assert!(commands[1].contains("--to-source 192.168.252.114"));
        // Deleting the pair again cancels both deletions.
        assert!(!batch.toggle_pair_delete(&orig_dnat, &orig_snat).unwrap());
        assert!(batch.is_empty());
    }

    #[test]
    fn pair_edit_can_change_only_the_snat_side() {
        let (orig_dnat, orig_snat) = pair_originals();
        let mut form = pair_form();
        form.snat_to = "192.168.252.200".into();
        let (new_dnat, new_snat) = build_pair(&form).unwrap();
        let mut batch = Batch::default();
        let changed = batch
            .queue_pair_edit(orig_dnat, new_dnat, orig_snat, new_snat)
            .unwrap();
        assert_eq!(changed, (false, true));
        assert_eq!(batch.replace_count(), 1);
        let commands = batch.commands("nat").unwrap();
        assert_eq!(commands.len(), 1);
        assert!(commands[0].starts_with("iptables -t nat -R POSTROUTING 1 "));
        assert!(commands[0].contains("--to-source 192.168.252.200"));
    }

    #[test]
    fn overlong_single_command_lines_are_rejected() {
        let mut batch = Batch::default();
        let rule = Rule {
            chain: "POSTROUTING".into(),
            advanced: true,
            spec: format!(
                "-j SNAT --to-source 203.0.113.1 -m comment --comment {}",
                "y".repeat(MAX_COMMAND_LINE_BYTES)
            ),
            ..Default::default()
        };
        batch.queue_new(rule).unwrap();
        let error = batch.script("nat", "-P POSTROUTING ACCEPT\n").unwrap_err();
        assert!(error.contains("单条规则命令过长"), "{error}");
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
