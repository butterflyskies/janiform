// Alice owns the note. Only the owner can change who edits it.
permit(principal, action, resource is Notes::Note)
when { principal == resource.owner };

// Bob can always read. Each edit sees the current sharing setting.
permit(principal, action == Action::"read", resource is Notes::Note)
when { principal == resource.reader };

permit(principal, action == Action::"edit", resource is Notes::Note)
when { principal == resource.reader && resource.shared };
