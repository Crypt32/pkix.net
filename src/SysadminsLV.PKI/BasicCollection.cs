using System;
using System.Collections;
using System.Collections.Generic;

namespace SysadminsLV.PKI;

/// <summary>
/// Represents a strongly-typed collection of <strong>T</strong> objects.
/// </summary>
/// <typeparam name="T">The type of elements in the list.</typeparam>
/// <remarks>This class is abstract and cannot be used directly. Inherit from this class instead.</remarks>
public abstract class BasicCollection<T> : IList<T> {
    /// <summary>
    /// Gets internal list.
    /// </summary>
    protected readonly List<T> InternalList;

    /// <summary>
    /// Initializes a new instance of the <strong>T</strong> class.
    /// </summary>
    protected BasicCollection() {
        InternalList = [];
    }
    /// <summary>
    /// Initializes a new instance of the <see cref="BasicCollection{T}"/> class that contains elements copied
    /// from the specified collection and has sufficient capacity to accommodate the number of elements copied.
    /// </summary>
    /// <param name="collection">The collection whose elements are copied to the new list.</param>
    /// <exception cref="ArgumentNullException"><strong>collection</strong> is null.</exception>
    /// <exception cref="ArgumentException"><strong>collection</strong> contains a null element.</exception>
    protected BasicCollection(IEnumerable<T> collection) {
        if (collection is null) {
            throw new ArgumentNullException(nameof(collection));
        }
        InternalList = [..collection];
        ThrowIfHasNull(InternalList, nameof(collection));
    }

    /// <inheritdoc />
    public IEnumerator<T> GetEnumerator() {
        return InternalList.GetEnumerator();
    }
    /// <inheritdoc />
    /// <internalonly />
    IEnumerator IEnumerable.GetEnumerator() {
        return GetEnumerator();
    }

    /// <inheritdoc />
    public Int32 Count => InternalList.Count;
    /// <inheritdoc />
    public Boolean IsReadOnly { get; }
    /// <exception cref="ArgumentNullException">The value is null.</exception>
    /// <inheritdoc />
    public T this[Int32 index] {
        get => InternalList[index];
        set {
            ThrowIfNull(value, nameof(value));
            InternalList[index] = value;
        }
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentNullException"><strong>item</strong> is null.</exception>
    /// <exception cref="T:System.AccessViolationException">A collection is read-only.</exception>
    public virtual void Add(T item) {
        ThrowIfNull(item, nameof(item));
        InternalList.Add(item);
    }
    /// <inheritdoc cref="List{T}"/>
    /// <exception cref="AccessViolationException">A collection is read-only.</exception>
    public virtual void AddRange(IEnumerable<T> collection) {
        if (collection is null) {
            throw new ArgumentNullException(nameof(collection));
        }
        // materialize first: nothing is added when any element is null
        var items = new List<T>(collection);
        ThrowIfHasNull(items, nameof(collection));
        InternalList.AddRange(items);
    }
    /// <inheritdoc />
    public void Clear() {
        InternalList.Clear();
    }
    /// <inheritdoc />
    public Boolean Contains(T item) {
        return InternalList.Contains(item);
    }
    /// <inheritdoc />
    public void CopyTo(T[] array, Int32 arrayIndex) {
        InternalList.CopyTo(array, arrayIndex);
    }
    /// <inheritdoc />
    /// <exception cref="AccessViolationException">A collection is read-only.</exception>
    public virtual Boolean Remove(T item) {
        return InternalList.Remove(item);
    }
    /// <inheritdoc />
    public Int32 IndexOf(T item) {
        return InternalList.IndexOf(item);
    }
    /// <inheritdoc />
    /// <exception cref="AccessViolationException">A collection is read-only.</exception>
    public virtual void Insert(Int32 index, T item) {
        ThrowIfNull(item, nameof(item));
        InternalList.Insert(index, item);
    }
    /// <inheritdoc />
    /// <exception cref="AccessViolationException">A collection is read-only.</exception>
    public virtual void RemoveAt(Int32 index) {
        InternalList.RemoveAt(index);
    }

    static void ThrowIfNull(T item, String paramName) {
        if (item is null) {
            throw new ArgumentNullException(paramName);
        }
    }
    static void ThrowIfHasNull(IEnumerable<T> items, String paramName) {
        foreach (T item in items) {
            if (item is null) {
                throw new ArgumentException("The collection contains a null element.", paramName);
            }
        }
    }
}